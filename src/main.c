#include "config/config.h"
#include "crypto/crypto_2022.h"
#include "event/loop.h"
#include "server/tcp_relay.h"
#include "server/udp_relay.h"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define SS_MAX_WORKERS 32

static ss_loop_t *g_worker_loops[SS_MAX_WORKERS];
static int g_worker_count = 0;

static void print_usage(const char *prog) {
    printf(
        "ss2022-server v%s - Native Shadowsocks 2022 (SIP022 + SIP023) Server in C\n"
        "Target: Debian 13 (Linux epoll + SO_REUSEPORT) & macOS (kqueue), Dual-Stack IPv4/IPv6 TCP + UDP\n\n"
        "Usage:\n"
        "  %s run    [-c server.json] [options]   Run in foreground (ideal for systemd)\n"
        "  %s start  [-c server.json] [options]   Start as background daemon\n"
        "  %s stop   [--pid-file path]            Stop background daemon\n"
        "  %s status [--pid-file path]            Check daemon status\n"
        "  %s keygen [method]                     Generate random Base64 PSK\n"
        "  %s uri    -c server.json [-H host]     Print ss:// URI(s) for client import\n\n"
        "Options:\n"
        "  -c, --config <path>      Path to JSON config file\n"
        "  -b, --listen <ip>        Listen IP (default: :: dual-stack IPv4+IPv6)\n"
        "  -p, --port <port>        Listen TCP/UDP port (default: 8388)\n"
        "  -m, --method <cipher>    2022-blake3-aes-128-gcm | 2022-blake3-aes-256-gcm | 2022-blake3-chacha20-poly1305\n"
        "  -k, --password <psk>     Base64 PSK (or iPSK:uPSK for SIP023)\n"
        "  -w, --workers <N>        SO_REUSEPORT worker threads (default: auto CPU cores on Linux)\n"
        "      --ipv6-only          Set IPV6_V6ONLY=1 when listening on IPv6\n"
        "      --ipv4-only          Restrict outbound connections to IPv4 only\n"
        "      --prefer-ipv6        Prefer IPv6 outbound over IPv4 (default prefers IPv4)\n"
        "      --allow-private      Allow outbound to loopback/private IPs (for local testing)\n"
        "      --no-tcp             Disable TCP relay\n"
        "      --no-udp             Disable UDP relay\n"
        "      --pid-file <path>    PID file path (default: /tmp/ss2022-server.pid)\n"
        "      --log-file <path>    Log file path (daemon mode)\n"
        "  -H, --host <public_ip>   Public IP/domain for 'uri' subcommand\n"
        "  -v, --verbose            Enable DEBUG logging\n"
        "  -V, --version            Show version\n"
        "  -h, --help               Show this help\n",
        SS2022_SRV_VERSION, prog, prog, prog, prog, prog, prog);
}

static void on_sig(ss_loop_t *loop, int signo, void *arg) {
    (void)loop;
    (void)arg;
    LOG_INFO("Received signal %d, shutting down ss2022-server cleanly...", signo);
    for (int i = 0; i < g_worker_count; i++) {
        if (g_worker_loops[i]) ss_loop_stop(g_worker_loops[i]);
    }
}

static int cmd_keygen(const char *method_opt) {
    if (ss_crypto_global_init() != 0) return 1;
    const char *method = (method_opt && method_opt[0]) ? method_opt : "2022-blake3-aes-256-gcm";
    size_t key_len = 0, salt_len = 0;
    if (ss_cipher_from_name(method, &key_len, &salt_len) == SS_CIPHER_NONE) {
        fprintf(stderr, "Unsupported cipher '%s'\n", method);
        return 1;
    }
    uint8_t raw[32];
    char b64[64];
    ss_crypto_random_bytes(raw, key_len);
    ss_base64_encode(raw, key_len, b64, sizeof(b64));
    sodium_memzero(raw, sizeof(raw));
    printf("%s\n", b64);
    sodium_memzero(b64, sizeof(b64));
    return 0;
}

static void print_ss_uri(const char *method, const char *password, const char *host, uint16_t port, const char *tag) {
    char userinfo[600];
    snprintf(userinfo, sizeof(userinfo), "%s:%s", method, password);
    char b64[1024];
    ss_base64_encode((const uint8_t *)userinfo, strlen(userinfo), b64, sizeof(b64));

    bool is_v6 = (strchr(host, ':') != NULL && host[0] != '[');
    if (is_v6) {
        printf("ss://%s@[%s]:%u#%s\n", b64, host, port, tag);
    } else {
        printf("ss://%s@%s:%u#%s\n", b64, host, port, tag);
    }
    sodium_memzero(userinfo, sizeof(userinfo));
    sodium_memzero(b64, sizeof(b64));
}

static int read_pid_file(const char *path, pid_t *out_pid) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    long p = 0;
    int rc = (fscanf(fp, "%ld", &p) == 1 && p > 0) ? 0 : -1;
    fclose(fp);
    if (rc == 0 && out_pid) *out_pid = (pid_t)p;
    return rc;
}

static int write_pid_file(const char *path, pid_t pid) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    FILE *fp = fdopen(fd, "w");
    if (!fp) {
        close(fd);
        return -1;
    }
    fprintf(fp, "%ld\n", (long)pid);
    fclose(fp);
    return 0;
}

typedef struct {
    int worker_id;
    const ss_srv_bundle_t *bundle;
    ss_salt_filter_t **shared_salt_filters;
    ss_loop_t *loop;
    ss_tcp_server_t *tcp_srvs[SS2022_MAX_SERVERS];
    ss_udp_server_t *udp_srvs[SS2022_MAX_SERVERS];
    pthread_t tid;
} worker_ctx_t;

static int worker_init_listeners(worker_ctx_t *w, char *err, size_t err_len) {
    const ss_srv_bundle_t *bundle = w->bundle;
    for (size_t i = 0; i < bundle->count; i++) {
        const ss_srv_config_t *s = &bundle->servers[i];
        if (s->enable_tcp) {
            w->tcp_srvs[i] = ss_tcp_server_start_with_salt_filter(
                w->loop, s, w->shared_salt_filters[i], err, err_len);
            if (!w->tcp_srvs[i]) return -1;
        }
        if (s->enable_udp) {
            w->udp_srvs[i] = ss_udp_server_start(w->loop, s, err, err_len);
            if (!w->udp_srvs[i]) return -1;
        }
    }
    return 0;
}

static void worker_cleanup(worker_ctx_t *w) {
    for (size_t i = 0; i < w->bundle->count; i++) {
        if (w->tcp_srvs[i]) { ss_tcp_server_stop(w->tcp_srvs[i]); w->tcp_srvs[i] = NULL; }
        if (w->udp_srvs[i]) { ss_udp_server_stop(w->udp_srvs[i]); w->udp_srvs[i] = NULL; }
    }
    if (w->loop) {
        ss_loop_destroy(w->loop);
        w->loop = NULL;
    }
}

static void *worker_thread_main(void *arg) {
    worker_ctx_t *w = (worker_ctx_t *)arg;
    ss_loop_run(w->loop);
    ss_crypto_thread_cleanup();
    return NULL;
}

static int default_worker_count(int configured) {
    if (configured > 0) {
        return (configured > SS_MAX_WORKERS) ? SS_MAX_WORKERS : configured;
    }
#ifdef __linux__
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) ncpu = 1;
    if (ncpu > 8) ncpu = 8;
    return (int)ncpu;
#else
    return 1;
#endif
}

static int run_server_bundle(const ss_srv_bundle_t *bundle, bool daemonize, bool verbose) {
    if (ss_crypto_global_init() != 0) {
        fprintf(stderr, "Fatal: libsodium initialization failed\n");
        return 1;
    }

    int nworkers = default_worker_count(bundle->workers);

    if (daemonize) {
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            return 1;
        }
        if (pid > 0) {
            if (bundle->count == 1) {
                printf("ss2022-server started (pid=%ld, listen=%s:%u, cipher=%s, workers=%d)\n",
                       (long)pid, bundle->servers[0].listen, bundle->servers[0].port,
                       bundle->servers[0].method, nworkers);
            } else {
                printf("ss2022-server started (pid=%ld, listeners=%zu, workers=%d)\n",
                       (long)pid, bundle->count, nworkers);
            }
            return 0;
        }
        setsid();
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
    }

    const char *log_path = bundle->log_file[0] ? bundle->log_file : (daemonize ? "/tmp/ss2022-server.log" : NULL);
    ss_log_init(verbose ? SS_LOG_DEBUG : SS_LOG_INFO, log_path);
    write_pid_file(bundle->pid_file, getpid());

    ss_salt_filter_t *shared_salt_filters[SS2022_MAX_SERVERS] = {0};
    for (size_t i = 0; i < bundle->count; i++) {
        if (bundle->servers[i].enable_tcp) {
            shared_salt_filters[i] = (ss_salt_filter_t *)calloc(1, sizeof(*shared_salt_filters[i]));
            if (!shared_salt_filters[i]) {
                LOG_ERROR("Out of memory allocating shared salt filter");
                for (size_t k = 0; k < i; k++) {
                    if (shared_salt_filters[k]) {
                        ss_salt_filter_destroy(shared_salt_filters[k]);
                        free(shared_salt_filters[k]);
                    }
                }
                unlink(bundle->pid_file);
                return 1;
            }
            ss_salt_filter_init(shared_salt_filters[i]);
        }
    }

    worker_ctx_t *workers = (worker_ctx_t *)calloc((size_t)nworkers, sizeof(*workers));
    if (!workers) {
        LOG_ERROR("Out of memory allocating worker contexts");
        for (size_t k = 0; k < bundle->count; k++) {
            if (shared_salt_filters[k]) {
                ss_salt_filter_destroy(shared_salt_filters[k]);
                free(shared_salt_filters[k]);
            }
        }
        unlink(bundle->pid_file);
        return 1;
    }

    g_worker_count = nworkers;
    char err[256] = {0};
    for (int i = 0; i < nworkers; i++) {
        workers[i].worker_id = i;
        workers[i].bundle = bundle;
        workers[i].shared_salt_filters = shared_salt_filters;
        workers[i].loop = ss_loop_create();
        if (!workers[i].loop) {
            LOG_ERROR("Worker[%d]: failed to create event loop", i);
            for (int j = 0; j <= i; j++) { worker_cleanup(&workers[j]); g_worker_loops[j] = NULL; }
            g_worker_count = 0;
            free(workers);
            for (size_t k = 0; k < bundle->count; k++) {
                if (shared_salt_filters[k]) {
                    ss_salt_filter_destroy(shared_salt_filters[k]);
                    free(shared_salt_filters[k]);
                }
            }
            unlink(bundle->pid_file);
            return 1;
        }
        g_worker_loops[i] = workers[i].loop;
        if (i == 0) {
            ss_loop_on_signal(workers[0].loop, SIGINT, on_sig, NULL);
            ss_loop_on_signal(workers[0].loop, SIGTERM, on_sig, NULL);
        }
        if (worker_init_listeners(&workers[i], err, sizeof(err)) != 0) {
            LOG_ERROR("Worker[%d]: %s", i, err);
            for (int j = 0; j <= i; j++) { worker_cleanup(&workers[j]); g_worker_loops[j] = NULL; }
            g_worker_count = 0;
            free(workers);
            for (size_t k = 0; k < bundle->count; k++) {
                if (shared_salt_filters[k]) {
                    ss_salt_filter_destroy(shared_salt_filters[k]);
                    free(shared_salt_filters[k]);
                }
            }
            unlink(bundle->pid_file);
            return 1;
        }
    }

    for (size_t i = 0; i < bundle->count; i++) {
        const ss_srv_config_t *s = &bundle->servers[i];
        LOG_INFO("ss2022-server v%s listener[%zu]%s%s%s ready on %s:%u (%s, tcp=%s, udp=%s, users=%zu, workers=%d, prefer=%s%s)",
                 SS2022_SRV_VERSION, i,
                 s->tag[0] ? " [" : "", s->tag[0] ? s->tag : "", s->tag[0] ? "]" : "",
                 s->listen, s->port, s->method,
                 s->enable_tcp ? "on" : "off",
                 s->enable_udp ? "on" : "off",
                 s->user_count, nworkers,
                 s->ipv4_only ? "ipv4-only" : (s->prefer_ipv4 ? "ipv4-first" : "ipv6-first"),
                 s->block_private ? ", block-private=on" : ", block-private=off");
    }

    /* Spawn SO_REUSEPORT worker threads 1..nworkers-1; run worker 0 on main thread */
    for (int i = 1; i < nworkers; i++) {
        if (pthread_create(&workers[i].tid, NULL, worker_thread_main, &workers[i]) != 0) {
            LOG_ERROR("Failed to spawn worker thread %d", i);
            on_sig(workers[0].loop, SIGTERM, NULL);
            for (int j = 1; j < i; j++) pthread_join(workers[j].tid, NULL);
            for (int j = 0; j < nworkers; j++) { worker_cleanup(&workers[j]); g_worker_loops[j] = NULL; }
            g_worker_count = 0;
            free(workers);
            for (size_t k = 0; k < bundle->count; k++) {
                if (shared_salt_filters[k]) {
                    ss_salt_filter_destroy(shared_salt_filters[k]);
                    free(shared_salt_filters[k]);
                }
            }
            unlink(bundle->pid_file);
            return 1;
        }
    }

    ss_loop_run(workers[0].loop);

    for (int i = 1; i < nworkers; i++) {
        ss_loop_stop(workers[i].loop);
        pthread_join(workers[i].tid, NULL);
    }
    for (int i = 0; i < nworkers; i++) {
        worker_cleanup(&workers[i]);
        g_worker_loops[i] = NULL;
    }
    g_worker_count = 0;
    free(workers);
    for (size_t k = 0; k < bundle->count; k++) {
        if (shared_salt_filters[k]) {
            ss_salt_filter_destroy(shared_salt_filters[k]);
            free(shared_salt_filters[k]);
        }
    }
    ss_crypto_thread_cleanup();
    unlink(bundle->pid_file);
    LOG_INFO("ss2022-server stopped cleanly.");
    ss_log_close();
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }
    const char *subcmd = argv[1];
    if (strcmp(subcmd, "-h") == 0 || strcmp(subcmd, "--help") == 0 || strcmp(subcmd, "help") == 0) {
        print_usage(argv[0]);
        return 0;
    }
    if (strcmp(subcmd, "-V") == 0 || strcmp(subcmd, "--version") == 0 || strcmp(subcmd, "version") == 0) {
        printf("ss2022-server %s\n", SS2022_SRV_VERSION);
        return 0;
    }
    if (strcmp(subcmd, "keygen") == 0) {
        return cmd_keygen(argc >= 3 ? argv[2] : NULL);
    }

    ss_srv_bundle_t bundle;
    ss_srv_bundle_init_defaults(&bundle);

    static struct option long_opts[] = {
        {"config",        required_argument, NULL, 'c'},
        {"listen",        required_argument, NULL, 'b'},
        {"port",          required_argument, NULL, 'p'},
        {"method",        required_argument, NULL, 'm'},
        {"password",      required_argument, NULL, 'k'},
        {"host",          required_argument, NULL, 'H'},
        {"workers",       required_argument, NULL, 'w'},
        {"ipv6-only",     no_argument,       NULL, 1001},
        {"ipv4-only",     no_argument,       NULL, 1002},
        {"prefer-ipv6",   no_argument,       NULL, 1003},
        {"allow-private", no_argument,       NULL, 1004},
        {"no-tcp",        no_argument,       NULL, 1005},
        {"no-udp",        no_argument,       NULL, 1006},
        {"pid-file",      required_argument, NULL, 1007},
        {"log-file",      required_argument, NULL, 1008},
        {"verbose",       no_argument,       NULL, 'v'},
        {"help",          no_argument,       NULL, 'h'},
        {NULL, 0, NULL, 0}
    };

    const char *cfg_path = NULL;
    const char *cli_listen = NULL;
    int cli_port = -1;
    int cli_workers = -1;
    const char *cli_method = NULL;
    const char *cli_password = NULL;
    const char *cli_host = NULL;
    const char *cli_pid_file = NULL;
    const char *cli_log_file = NULL;
    bool cli_v6only = false;
    bool cli_v4only = false;
    bool cli_prefer_v6 = false;
    bool cli_allow_priv = false;
    bool cli_no_tcp = false;
    bool cli_no_udp = false;
    bool verbose = false;

    optind = 2;
    int ch;
    while ((ch = getopt_long(argc, argv, "c:b:p:m:k:H:w:vh", long_opts, NULL)) != -1) {
        switch (ch) {
            case 'c': cfg_path = optarg; break;
            case 'b': cli_listen = optarg; break;
            case 'p': cli_port = atoi(optarg); break;
            case 'm': cli_method = optarg; break;
            case 'k': cli_password = optarg; break;
            case 'H': cli_host = optarg; break;
            case 'w': cli_workers = atoi(optarg); break;
            case 1001: cli_v6only = true; break;
            case 1002: cli_v4only = true; break;
            case 1003: cli_prefer_v6 = true; break;
            case 1004: cli_allow_priv = true; break;
            case 1005: cli_no_tcp = true; break;
            case 1006: cli_no_udp = true; break;
            case 1007: cli_pid_file = optarg; break;
            case 1008: cli_log_file = optarg; break;
            case 'v': verbose = true; break;
            case 'h': print_usage(argv[0]); return 0;
            default: print_usage(argv[0]); return 1;
        }
    }

    if (cli_pid_file) snprintf(bundle.pid_file, sizeof(bundle.pid_file), "%s", cli_pid_file);

    if (strcmp(subcmd, "status") == 0) {
        pid_t pid = 0;
        if (read_pid_file(bundle.pid_file, &pid) == 0 && kill(pid, 0) == 0) {
            printf("Status: RUNNING (pid=%ld, pid_file=%s)\n", (long)pid, bundle.pid_file);
            return 0;
        }
        printf("Status: STOPPED (pid_file=%s)\n", bundle.pid_file);
        return 1;
    }

    if (strcmp(subcmd, "stop") == 0) {
        pid_t pid = 0;
        if (read_pid_file(bundle.pid_file, &pid) == 0 && kill(pid, 0) == 0) {
            if (kill(pid, SIGTERM) != 0) {
                fprintf(stderr, "Failed to signal ss2022-server (pid=%ld): %s\n", (long)pid, strerror(errno));
                return 1;
            }
            bool stopped = false;
            for (int i = 0; i < 30; i++) {
                usleep(100000);
                if (kill(pid, 0) != 0) {
                    stopped = true;
                    break;
                }
            }
            if (!stopped) {
                fprintf(stderr, "ss2022-server (pid=%ld) did not exit within 3s; still running\n", (long)pid);
                return 1;
            }
            printf("Stopped ss2022-server (pid=%ld)\n", (long)pid);
            return 0;
        }
        printf("ss2022-server is not running.\n");
        return 0;
    }

    char err[256] = {0};
    if (cfg_path) {
        if (ss_srv_bundle_load_file(&bundle, cfg_path, err, sizeof(err)) != 0) {
            fprintf(stderr, "Config error: %s\n", err);
            return 1;
        }
    }
    if (cli_pid_file) snprintf(bundle.pid_file, sizeof(bundle.pid_file), "%s", cli_pid_file);
    if (cli_log_file) snprintf(bundle.log_file, sizeof(bundle.log_file), "%s", cli_log_file);
    if (cli_workers > 0) bundle.workers = cli_workers;

    for (size_t i = 0; i < bundle.count; i++) {
        ss_srv_config_t *s = &bundle.servers[i];
        if (cli_listen) snprintf(s->listen, sizeof(s->listen), "%s", cli_listen);
        if (cli_port > 0 && bundle.count == 1) s->port = (uint16_t)cli_port;
        if (cli_method) snprintf(s->method, sizeof(s->method), "%s", cli_method);
        if (cli_password && bundle.count == 1) snprintf(s->password, sizeof(s->password), "%s", cli_password);
        if (cli_v6only) s->ipv6_only = true;
        if (cli_v4only) s->ipv4_only = true;
        if (cli_prefer_v6) s->prefer_ipv4 = false;
        if (cli_allow_priv) s->block_private = false;
        if (cli_no_tcp) s->enable_tcp = false;
        if (cli_no_udp) s->enable_udp = false;

        if (ss_srv_config_validate_keys(s, err, sizeof(err)) != 0) {
            fprintf(stderr, "Server[%zu] config invalid: %s\n", i, err);
            sodium_memzero(&bundle, sizeof(bundle));
            return 1;
        }
    }

    if (strcmp(subcmd, "uri") == 0) {
        const char *pub_host = (cli_host && cli_host[0]) ? cli_host : "YOUR_SERVER_IP";
        for (size_t i = 0; i < bundle.count; i++) {
            const ss_srv_config_t *s = &bundle.servers[i];
            char base_tag[80];
            if (s->tag[0]) {
                snprintf(base_tag, sizeof(base_tag), "%s", s->tag);
            } else if (bundle.count > 1) {
                snprintf(base_tag, sizeof(base_tag), "ss2022-%u", s->port);
            } else {
                snprintf(base_tag, sizeof(base_tag), "ss2022");
            }
            if (s->user_count > 0) {
                for (size_t u = 0; u < s->user_count; u++) {
                    char combined[640], utag[160];
                    snprintf(combined, sizeof(combined), "%s:%s", s->password, s->users[u].password);
                    snprintf(utag, sizeof(utag), "%s-%s", base_tag, s->users[u].name);
                    print_ss_uri(s->method, combined, pub_host, s->port, utag);
                    sodium_memzero(combined, sizeof(combined));
                }
            } else {
                print_ss_uri(s->method, s->password, pub_host, s->port, base_tag);
            }
        }
        sodium_memzero(&bundle, sizeof(bundle));
        return 0;
    }

    if (strcmp(subcmd, "run") == 0 || strcmp(subcmd, "start") == 0) {
        int rc = run_server_bundle(&bundle, strcmp(subcmd, "start") == 0, verbose);
        sodium_memzero(&bundle, sizeof(bundle));
        return rc;
    }

    sodium_memzero(&bundle, sizeof(bundle));
    fprintf(stderr, "Unknown command '%s'\n", subcmd);
    print_usage(argv[0]);
    return 1;
}
