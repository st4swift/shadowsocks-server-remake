#ifndef SS2022_SRV_DNS_H
#define SS2022_SRV_DNS_H

#include "event/loop.h"

#define SS_DNS_MAX_CANDIDATES 6

typedef struct ss_dns_req ss_dns_req_t;

typedef void (*ss_dns_cb)(const struct sockaddr_storage *addrs,
                          const socklen_t *lens,
                          size_t count,
                          void *arg);

/* Fast non-blocking lookup: handles IPv4/IPv6 literals and 60s in-memory cache.
   Returns >0 (candidate count), 0 (cache miss), or -1 (blocked/invalid). */
int ss_dns_resolve_fast(const char *host,
                        uint16_t port,
                        bool prefer_ipv4,
                        bool ipv4_only,
                        bool block_private,
                        struct sockaddr_storage *out_addrs,
                        socklen_t *out_lens,
                        size_t max_out);

/* Synchronous lookup (checks cache first, then getaddrinfo). Used by UDP fallback. */
int ss_dns_resolve_sync(const char *host,
                        uint16_t port,
                        bool prefer_ipv4,
                        bool ipv4_only,
                        bool block_private,
                        struct sockaddr_storage *out_addrs,
                        socklen_t *out_lens,
                        size_t max_out);

/* Non-blocking async DNS lookup integrated into ss_loop_t. */
ss_dns_req_t *ss_dns_resolve_async(ss_loop_t *loop,
                                   const char *host,
                                   uint16_t port,
                                   bool prefer_ipv4,
                                   bool ipv4_only,
                                   bool block_private,
                                   ss_dns_cb cb,
                                   void *arg);

void ss_dns_cancel(ss_dns_req_t *req);

#endif /* SS2022_SRV_DNS_H */
