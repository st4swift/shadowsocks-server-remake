#include "server/dns.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#define SS_DNS_CACHE_SIZE   1024
#define SS_DNS_CACHE_TTL_MS 300000ULL

typedef struct {
    bool valid;
    char host[SS2022_MAX_DOMAIN_LEN + 1];
    bool prefer_ipv4;
    bool ipv4_only;
    uint64_t expires_ms;
    size_t count;
    struct sockaddr_storage addrs[SS_DNS_MAX_CANDIDATES];
    socklen_t lens[SS_DNS_MAX_CANDIDATES];
} dns_cache_entry_t;

static pthread_mutex_t g_dns_mu = PTHREAD_MUTEX_INITIALIZER;
static dns_cache_entry_t g_dns_cache[SS_DNS_CACHE_SIZE];
static size_t g_dns_cursor = 0;

static void set_ss_port(struct sockaddr_storage *ss, uint16_t port) {
    if (ss->ss_family == AF_INET) {
        ((struct sockaddr_in *)ss)->sin_port = htons(port);
    } else if (ss->ss_family == AF_INET6) {
        ((struct sockaddr_in6 *)ss)->sin6_port = htons(port);
    }
}

static int cache_lookup(const char *host, uint16_t port, bool prefer_ipv4, bool ipv4_only,
                        bool block_private,
                        struct sockaddr_storage *out_addrs, socklen_t *out_lens, size_t max_out) {
    uint64_t now = ss_now_ms();
    int found = 0;
    pthread_mutex_lock(&g_dns_mu);
    for (size_t i = 0; i < SS_DNS_CACHE_SIZE; i++) {
        dns_cache_entry_t *e = &g_dns_cache[i];
        if (e->valid && e->expires_ms > now &&
            e->prefer_ipv4 == prefer_ipv4 && e->ipv4_only == ipv4_only &&
            strcasecmp(e->host, host) == 0) {
            size_t n = 0;
            for (size_t j = 0; j < e->count && n < max_out; j++) {
                if (block_private && ss_addr_is_private_or_loopback((const struct sockaddr *)&e->addrs[j])) {
                    continue;
                }
                out_addrs[n] = e->addrs[j];
                out_lens[n] = e->lens[j];
                set_ss_port(&out_addrs[n], port);
                n++;
            }
            found = (int)n;
            break;
        }
    }
    pthread_mutex_unlock(&g_dns_mu);
    return found;
}

static void cache_store(const char *host, bool prefer_ipv4, bool ipv4_only,
                        const struct sockaddr_storage *addrs, const socklen_t *lens, size_t count) {
    if (!host || !host[0] || count == 0) return;
    if (count > SS_DNS_MAX_CANDIDATES) count = SS_DNS_MAX_CANDIDATES;
    uint64_t exp = ss_now_ms() + SS_DNS_CACHE_TTL_MS;
    pthread_mutex_lock(&g_dns_mu);
    dns_cache_entry_t *slot = NULL;
    for (size_t i = 0; i < SS_DNS_CACHE_SIZE; i++) {
        if (g_dns_cache[i].valid &&
            g_dns_cache[i].prefer_ipv4 == prefer_ipv4 &&
            g_dns_cache[i].ipv4_only == ipv4_only &&
            strcasecmp(g_dns_cache[i].host, host) == 0) {
            slot = &g_dns_cache[i];
            break;
        }
    }
    if (!slot) {
        slot = &g_dns_cache[g_dns_cursor % SS_DNS_CACHE_SIZE];
        g_dns_cursor = (g_dns_cursor + 1) % SS_DNS_CACHE_SIZE;
    }
    slot->valid = true;
    snprintf(slot->host, sizeof(slot->host), "%s", host);
    slot->prefer_ipv4 = prefer_ipv4;
    slot->ipv4_only = ipv4_only;
    slot->expires_ms = exp;
    slot->count = count;
    for (size_t i = 0; i < count; i++) {
        slot->addrs[i] = addrs[i];
        slot->lens[i] = lens[i];
        set_ss_port(&slot->addrs[i], 0);
    }
    pthread_mutex_unlock(&g_dns_mu);
}

int ss_dns_resolve_fast(const char *host, uint16_t port, bool prefer_ipv4, bool ipv4_only,
                        bool block_private,
                        struct sockaddr_storage *out_addrs, socklen_t *out_lens, size_t max_out) {
    if (!host || !host[0] || max_out == 0) return -1;
    ss_addr_t lit;
    if (ss_addr_set_host_port(&lit, host, port) == 0 && lit.atyp != SS_ATYP_DOMAIN) {
        if (ipv4_only && lit.atyp == SS_ATYP_IPV6) return -1;
        if (ss_addr_to_sockaddr(&lit, &out_addrs[0], &out_lens[0]) != 0) return -1;
        if (block_private && ss_addr_is_private_or_loopback((const struct sockaddr *)&out_addrs[0])) {
            return -1;
        }
        return 1;
    }
    return cache_lookup(host, port, prefer_ipv4, ipv4_only, block_private, out_addrs, out_lens, max_out);
}

int ss_dns_resolve_sync(const char *host, uint16_t port, bool prefer_ipv4, bool ipv4_only,
                        bool block_private,
                        struct sockaddr_storage *out_addrs, socklen_t *out_lens, size_t max_out) {
    int fast = ss_dns_resolve_fast(host, port, prefer_ipv4, ipv4_only, block_private,
                                   out_addrs, out_lens, max_out);
    if (fast != 0) return fast;

    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%u", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = ipv4_only ? AF_INET : AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) {
        return -1;
    }

    struct sockaddr_storage v4[SS_DNS_MAX_CANDIDATES];
    socklen_t v4_len[SS_DNS_MAX_CANDIDATES];
    size_t n4 = 0;

    struct sockaddr_storage v6[SS_DNS_MAX_CANDIDATES];
    socklen_t v6_len[SS_DNS_MAX_CANDIDATES];
    size_t n6 = 0;

    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) continue;
        if (block_private && ss_addr_is_private_or_loopback(ai->ai_addr)) continue;
        if (ai->ai_family == AF_INET && n4 < SS_DNS_MAX_CANDIDATES) {
            memcpy(&v4[n4], ai->ai_addr, ai->ai_addrlen);
            v4_len[n4] = (socklen_t)ai->ai_addrlen;
            n4++;
        } else if (ai->ai_family == AF_INET6 && !ipv4_only && n6 < SS_DNS_MAX_CANDIDATES) {
            memcpy(&v6[n6], ai->ai_addr, ai->ai_addrlen);
            v6_len[n6] = (socklen_t)ai->ai_addrlen;
            n6++;
        }
    }
    freeaddrinfo(res);

    size_t count = 0;
    if (prefer_ipv4) {
        for (size_t i = 0; i < n4 && count < max_out; i++) {
            out_addrs[count] = v4[i];
            out_lens[count] = v4_len[i];
            count++;
        }
        for (size_t i = 0; i < n6 && count < max_out; i++) {
            out_addrs[count] = v6[i];
            out_lens[count] = v6_len[i];
            count++;
        }
    } else {
        for (size_t i = 0; i < n6 && count < max_out; i++) {
            out_addrs[count] = v6[i];
            out_lens[count] = v6_len[i];
            count++;
        }
        for (size_t i = 0; i < n4 && count < max_out; i++) {
            out_addrs[count] = v4[i];
            out_lens[count] = v4_len[i];
            count++;
        }
    }

    if (count > 0) {
        cache_store(host, prefer_ipv4, ipv4_only, out_addrs, out_lens, count);
        return (int)count;
    }
    return -1;
}

typedef struct {
    pthread_mutex_t mu;
    int refcnt;
    bool cancelled;
    int notify_wr;
    char host[SS2022_MAX_DOMAIN_LEN + 1];
    uint16_t port;
    bool prefer_ipv4;
    bool ipv4_only;
    bool block_private;
    int ncand;
    struct sockaddr_storage addrs[SS_DNS_MAX_CANDIDATES];
    socklen_t lens[SS_DNS_MAX_CANDIDATES];
} dns_job_t;

struct ss_dns_req {
    ss_loop_t *loop;
    int pipe_rd;
    ss_io_t io;
    ss_timer_t timer;
    dns_job_t *job;
    ss_dns_cb cb;
    void *arg;
};

static void dns_job_unref(dns_job_t *job) {
    if (!job) return;
    pthread_mutex_lock(&job->mu);
    int left = --job->refcnt;
    pthread_mutex_unlock(&job->mu);
    if (left == 0) {
        pthread_mutex_destroy(&job->mu);
        free(job);
    }
}

static void *dns_worker_thread(void *arg) {
    dns_job_t *job = (dns_job_t *)arg;
    int n = ss_dns_resolve_sync(job->host, job->port,
                                job->prefer_ipv4, job->ipv4_only, job->block_private,
                                job->addrs, job->lens, SS_DNS_MAX_CANDIDATES);
    pthread_mutex_lock(&job->mu);
    job->ncand = n;
    int wfd = job->notify_wr;
    job->notify_wr = -1;
    bool cancelled = job->cancelled;
    pthread_mutex_unlock(&job->mu);

    if (wfd >= 0) {
        if (!cancelled) {
            uint8_t b = 1;
            ssize_t unused = write(wfd, &b, 1);
            (void)unused;
        }
        close(wfd);
    }
    dns_job_unref(job);
    return NULL;
}

static void dns_req_finish(ss_dns_req_t *req, bool timed_out) {
    ss_timer_stop(req->loop, &req->timer);
    if (req->pipe_rd >= 0) {
        ss_io_stop(req->loop, &req->io);
        close(req->pipe_rd);
        req->pipe_rd = -1;
    }
    dns_job_t *job = req->job;
    req->job = NULL;

    struct sockaddr_storage addrs[SS_DNS_MAX_CANDIDATES];
    socklen_t lens[SS_DNS_MAX_CANDIDATES];
    size_t count = 0;

    if (job) {
        pthread_mutex_lock(&job->mu);
        if (timed_out) {
            job->cancelled = true;
        } else if (job->ncand > 0) {
            count = (size_t)job->ncand;
            if (count > SS_DNS_MAX_CANDIDATES) count = SS_DNS_MAX_CANDIDATES;
            memcpy(addrs, job->addrs, count * sizeof(addrs[0]));
            memcpy(lens, job->lens, count * sizeof(lens[0]));
        }
        pthread_mutex_unlock(&job->mu);
        dns_job_unref(job);
    }

    ss_dns_cb cb = req->cb;
    void *cb_arg = req->arg;
    free(req);
    if (cb) {
        cb(addrs, lens, count, cb_arg);
    }
}

static void dns_pipe_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    (void)events;
    ss_dns_req_t *req = (ss_dns_req_t *)w->arg;
    if (req) dns_req_finish(req, false);
}

static void dns_timeout_cb(ss_loop_t *loop, ss_timer_t *t) {
    (void)loop;
    ss_dns_req_t *req = (ss_dns_req_t *)t->arg;
    if (req) dns_req_finish(req, true);
}

ss_dns_req_t *ss_dns_resolve_async(ss_loop_t *loop, const char *host, uint16_t port,
                                   bool prefer_ipv4, bool ipv4_only, bool block_private,
                                   ss_dns_cb cb, void *arg) {
    if (!loop || !host || !cb) return NULL;
    int pfd[2];
    if (pipe(pfd) != 0) return NULL;
    ss_set_cloexec(pfd[0]);
    ss_set_nonblocking(pfd[0]);
    ss_set_cloexec(pfd[1]);
    ss_set_nonblocking(pfd[1]);

    dns_job_t *job = (dns_job_t *)calloc(1, sizeof(*job));
    ss_dns_req_t *req = (ss_dns_req_t *)calloc(1, sizeof(*req));
    if (!job || !req) {
        free(job);
        free(req);
        close(pfd[0]);
        close(pfd[1]);
        return NULL;
    }

    pthread_mutex_init(&job->mu, NULL);
    job->refcnt = 2;
    job->notify_wr = pfd[1];
    snprintf(job->host, sizeof(job->host), "%s", host);
    job->port = port;
    job->prefer_ipv4 = prefer_ipv4;
    job->ipv4_only = ipv4_only;
    job->block_private = block_private;
    job->ncand = -1;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t tid;
    int rc = pthread_create(&tid, &attr, dns_worker_thread, job);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        close(pfd[0]);
        close(pfd[1]);
        pthread_mutex_destroy(&job->mu);
        free(job);
        free(req);
        return NULL;
    }

    req->loop = loop;
    req->pipe_rd = pfd[0];
    req->job = job;
    req->cb = cb;
    req->arg = arg;
    ss_io_start(loop, &req->io, req->pipe_rd, SS_EV_READ, dns_pipe_io_cb, req);
    ss_timer_start(loop, &req->timer, 6000, false, dns_timeout_cb, req);
    return req;
}

void ss_dns_cancel(ss_dns_req_t *req) {
    if (!req) return;
    ss_timer_stop(req->loop, &req->timer);
    if (req->pipe_rd >= 0) {
        ss_io_stop(req->loop, &req->io);
        close(req->pipe_rd);
        req->pipe_rd = -1;
    }
    if (req->job) {
        pthread_mutex_lock(&req->job->mu);
        req->job->cancelled = true;
        pthread_mutex_unlock(&req->job->mu);
        dns_job_unref(req->job);
        req->job = NULL;
    }
    free(req);
}
