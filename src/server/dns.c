#include "server/dns.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#define SS_DNS_CACHE_SIZE        2048 /* Must be power of two */
#define SS_DNS_CACHE_PROBE       8
#define SS_DNS_CACHE_TTL_MS      300000ULL
#define SS_DNS_NEG_CACHE_TTL_MS  5000ULL

#define SS_DNS_POOL_WORKERS      4
#define SS_DNS_QUEUE_CAP         256

typedef struct {
    bool valid;
    bool negative;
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

static size_t dns_hash_key(const char *host, bool prefer_ipv4, bool ipv4_only) {
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)host; *p; p++) {
        unsigned char c = (unsigned char)tolower(*p);
        h ^= (uint64_t)c;
        h *= 1099511628211ULL;
    }
    h ^= (uint64_t)((prefer_ipv4 ? 1U : 0U) | (ipv4_only ? 2U : 0U));
    h *= 1099511628211ULL;
    return (size_t)(h & (SS_DNS_CACHE_SIZE - 1));
}

static void set_ss_port(struct sockaddr_storage *ss, uint16_t port) {
    if (ss->ss_family == AF_INET) {
        ((struct sockaddr_in *)ss)->sin_port = htons(port);
    } else if (ss->ss_family == AF_INET6) {
        ((struct sockaddr_in6 *)ss)->sin6_port = htons(port);
    }
}

/* Returns >0 (candidates), 0 (miss), -1 (cached negative / all blocked) */
static int cache_lookup(const char *host, uint16_t port, bool prefer_ipv4, bool ipv4_only,
                        bool block_private,
                        struct sockaddr_storage *out_addrs, socklen_t *out_lens, size_t max_out) {
    uint64_t now = ss_now_ms();
    size_t start = dns_hash_key(host, prefer_ipv4, ipv4_only);
    int result = 0;

    pthread_mutex_lock(&g_dns_mu);
    for (size_t probe = 0; probe < SS_DNS_CACHE_PROBE; probe++) {
        dns_cache_entry_t *e = &g_dns_cache[(start + probe) & (SS_DNS_CACHE_SIZE - 1)];
        if (!e->valid) continue;
        if (e->expires_ms <= now) {
            e->valid = false;
            continue;
        }
        if (e->prefer_ipv4 == prefer_ipv4 && e->ipv4_only == ipv4_only &&
            strcasecmp(e->host, host) == 0) {
            if (e->negative) {
                result = -1;
                break;
            }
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
            result = (n > 0) ? (int)n : -1;
            break;
        }
    }
    pthread_mutex_unlock(&g_dns_mu);
    return result;
}

static void cache_store_internal(const char *host, bool prefer_ipv4, bool ipv4_only,
                                 bool negative,
                                 const struct sockaddr_storage *addrs, const socklen_t *lens, size_t count) {
    if (!host || !host[0]) return;
    if (!negative && count == 0) return;
    if (count > SS_DNS_MAX_CANDIDATES) count = SS_DNS_MAX_CANDIDATES;

    uint64_t now = ss_now_ms();
    uint64_t exp = now + (negative ? SS_DNS_NEG_CACHE_TTL_MS : SS_DNS_CACHE_TTL_MS);
    size_t start = dns_hash_key(host, prefer_ipv4, ipv4_only);

    pthread_mutex_lock(&g_dns_mu);
    dns_cache_entry_t *slot = NULL;
    dns_cache_entry_t *free_slot = NULL;
    dns_cache_entry_t *oldest = NULL;
    uint64_t oldest_exp = UINT64_MAX;

    for (size_t probe = 0; probe < SS_DNS_CACHE_PROBE; probe++) {
        dns_cache_entry_t *e = &g_dns_cache[(start + probe) & (SS_DNS_CACHE_SIZE - 1)];
        if (e->valid && e->expires_ms <= now) {
            e->valid = false;
        }
        if (!e->valid) {
            if (!free_slot) free_slot = e;
            continue;
        }
        if (e->prefer_ipv4 == prefer_ipv4 && e->ipv4_only == ipv4_only &&
            strcasecmp(e->host, host) == 0) {
            slot = e;
            break;
        }
        if (e->expires_ms < oldest_exp) {
            oldest_exp = e->expires_ms;
            oldest = e;
        }
    }
    if (!slot) {
        slot = free_slot ? free_slot : (oldest ? oldest : &g_dns_cache[start]);
    }

    slot->valid = true;
    slot->negative = negative;
    snprintf(slot->host, sizeof(slot->host), "%s", host);
    slot->prefer_ipv4 = prefer_ipv4;
    slot->ipv4_only = ipv4_only;
    slot->expires_ms = exp;
    slot->count = negative ? 0 : count;
    for (size_t i = 0; !negative && i < count; i++) {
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

    int gai_rc = getaddrinfo(host, pstr, &hints, &res);
    if (gai_rc != 0 || !res) {
        if (gai_rc == EAI_NONAME || gai_rc == EAI_NODATA) {
            cache_store_internal(host, prefer_ipv4, ipv4_only, true, NULL, NULL, 0);
        }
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
        cache_store_internal(host, prefer_ipv4, ipv4_only, false, out_addrs, out_lens, count);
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

/* Bounded persistent DNS worker thread pool (eliminates per-query pthread_create storms) */
static pthread_mutex_t g_pool_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_pool_cv = PTHREAD_COND_INITIALIZER;
static pthread_once_t  g_pool_once = PTHREAD_ONCE_INIT;
static dns_job_t      *g_pool_q[SS_DNS_QUEUE_CAP];
static size_t          g_pool_head = 0;
static size_t          g_pool_tail = 0;
static size_t          g_pool_len = 0;
static bool            g_pool_ready = false;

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

static void dns_execute_job(dns_job_t *job) {
    pthread_mutex_lock(&job->mu);
    bool pre_cancelled = job->cancelled;
    pthread_mutex_unlock(&job->mu);

    int n = -1;
    if (!pre_cancelled) {
        n = ss_dns_resolve_sync(job->host, job->port,
                                job->prefer_ipv4, job->ipv4_only, job->block_private,
                                job->addrs, job->lens, SS_DNS_MAX_CANDIDATES);
    }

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
}

static void *dns_pool_worker(void *arg) {
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&g_pool_mu);
        while (g_pool_len == 0) {
            pthread_cond_wait(&g_pool_cv, &g_pool_mu);
        }
        dns_job_t *job = g_pool_q[g_pool_head];
        g_pool_q[g_pool_head] = NULL;
        g_pool_head = (g_pool_head + 1) % SS_DNS_QUEUE_CAP;
        g_pool_len--;
        pthread_mutex_unlock(&g_pool_mu);

        if (job) {
            dns_execute_job(job);
        }
    }
    return NULL;
}

static void dns_pool_init_once(void) {
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    /* 1 MiB stack per worker (ample for glibc NSS/getaddrinfo while far leaner than 8 MiB default) */
    (void)pthread_attr_setstacksize(&attr, 1024 * 1024);

    int spawned = 0;
    for (int i = 0; i < SS_DNS_POOL_WORKERS; i++) {
        pthread_t tid;
        int rc = pthread_create(&tid, &attr, dns_pool_worker, NULL);
        if (rc == 0) {
            spawned++;
        } else {
            LOG_ERROR("DNS worker thread[%d] pthread_create failed: %s", i, strerror(rc));
        }
    }
    pthread_attr_destroy(&attr);
    g_pool_ready = (spawned > 0);
    if (!g_pool_ready) {
        LOG_ERROR("Fatal: DNS worker pool failed to spawn any threads");
    }
}

static bool dns_pool_enqueue(dns_job_t *job) {
    pthread_once(&g_pool_once, dns_pool_init_once);
    if (!g_pool_ready) return false;

    pthread_mutex_lock(&g_pool_mu);
    if (g_pool_len >= SS_DNS_QUEUE_CAP) {
        pthread_mutex_unlock(&g_pool_mu);
        return false;
    }
    g_pool_q[g_pool_tail] = job;
    g_pool_tail = (g_pool_tail + 1) % SS_DNS_QUEUE_CAP;
    g_pool_len++;
    pthread_cond_signal(&g_pool_cv);
    pthread_mutex_unlock(&g_pool_mu);
    return true;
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

    if (!dns_pool_enqueue(job)) {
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
