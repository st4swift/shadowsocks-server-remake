#include "server/tcp_relay.h"
#include "crypto/crypto_2022.h"
#include "server/dns.h"

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SS_TCP_HIGH_WATERMARK       (2 * 1024 * 1024)
#define SS_TCP_READ_BUDGET          (512 * 1024)
#define SS_TCP_INIT_BUF_CAP         16384
#define SS_TCP_CONNECT_TIMEOUT_MS   8000
#define SS_TCP_MAX_CONNS_PER_WORKER 4096

typedef enum {
    SRV_RX_WAIT_FIXED = 0,
    SRV_RX_WAIT_VAR_HDR,
    SRV_RX_WAIT_CHUNK_LEN,
    SRV_RX_WAIT_CHUNK_DATA,
} srv_rx_state_t;

typedef struct srv_tcp_sess srv_tcp_sess_t;

struct srv_tcp_sess {
    ss_tcp_server_t *srv;
    srv_tcp_sess_t *prev;
    srv_tcp_sess_t *next;

    int cfd;
    ss_io_t cio;
    bool c_read_paused;
    bool c_eof;
    bool c_shut_wr;

    int ufd;
    ss_io_t uio;
    ss_timer_t connect_timer;
    ss_dns_req_t *dns_req;
    bool u_connected;
    bool u_read_paused;
    bool u_eof;
    bool u_shut_wr;

    bool resp_hdr_sent;
    bool closing;
    uint64_t last_active_ms;

    uint8_t upsk[32];
    uint8_t req_salt[32];
    uint8_t resp_salt[32];
    ss_aead_ctx_t rx_aead;
    ss_aead_ctx_t tx_aead;
    srv_rx_state_t rx_state;
    uint16_t var_hdr_len;
    uint16_t chunk_len;

    ss_addr_t target;
    struct sockaddr_storage candidates[SS_DNS_MAX_CANDIDATES];
    socklen_t candidate_lens[SS_DNS_MAX_CANDIDATES];
    size_t candidate_count;
    size_t candidate_idx;

    ss_buf_t c_rx;
    ss_buf_t c_tx;
    ss_buf_t u_tx;
};

struct ss_tcp_server {
    ss_loop_t *loop;
    const ss_srv_config_t *cfg;
    int listen_fd;
    ss_io_t listen_io;
    ss_timer_t maint_timer;
    ss_salt_filter_t *salt_filter;
    bool owns_salt_filter;
    uint8_t scratch_buf[65536];

    srv_tcp_sess_t *sessions;
    uint64_t active_conns;
    uint64_t total_conns;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t last_cap_warn_ms;
};

static void srv_sess_update_watchers(srv_tcp_sess_t *s) {
    if (!s || s->closing) return;
    if (s->cfd >= 0 && s->c_eof && s->c_shut_wr) {
        ss_io_stop(s->srv->loop, &s->cio);
        close(s->cfd);
        s->cfd = -1;
    }
    if (s->ufd >= 0 && s->u_eof && s->u_shut_wr) {
        ss_io_stop(s->srv->loop, &s->uio);
        close(s->ufd);
        s->ufd = -1;
    }
    if (s->cfd >= 0) {
        s->c_read_paused = (ss_buf_readable(&s->u_tx) >= SS_TCP_HIGH_WATERMARK);
        uint32_t cev = 0;
        if (!s->c_eof && !s->c_read_paused) cev |= SS_EV_READ;
        if (ss_buf_readable(&s->c_tx) > 0) cev |= SS_EV_WRITE;
        ss_io_mod(s->srv->loop, &s->cio, cev);
    }
    if (s->ufd >= 0) {
        s->u_read_paused = (ss_buf_readable(&s->c_tx) >= SS_TCP_HIGH_WATERMARK);
        uint32_t uev = 0;
        if (!s->u_connected) {
            uev = SS_EV_READ | SS_EV_WRITE;
        } else {
            if (!s->u_eof && !s->u_read_paused) uev |= SS_EV_READ;
            if (ss_buf_readable(&s->u_tx) > 0) uev |= SS_EV_WRITE;
        }
        ss_io_mod(s->srv->loop, &s->uio, uev);
    }
}

static void srv_sess_close(srv_tcp_sess_t *s) {
    if (!s || s->closing) return;
    s->closing = true;
    ss_tcp_server_t *srv = s->srv;

    if (s->prev) s->prev->next = s->next;
    else srv->sessions = s->next;
    if (s->next) s->next->prev = s->prev;
    if (srv->active_conns > 0) srv->active_conns--;

    ss_timer_stop(srv->loop, &s->connect_timer);
    if (s->dns_req) {
        ss_dns_cancel(s->dns_req);
        s->dns_req = NULL;
    }
    if (s->cfd >= 0) {
        ss_io_stop(srv->loop, &s->cio);
        close(s->cfd);
        s->cfd = -1;
    }
    if (s->ufd >= 0) {
        ss_io_stop(srv->loop, &s->uio);
        close(s->ufd);
        s->ufd = -1;
    }
    ss_aead_ctx_free(&s->rx_aead);
    ss_aead_ctx_free(&s->tx_aead);
    sodium_memzero(s->upsk, sizeof(s->upsk));
    sodium_memzero(s->req_salt, sizeof(s->req_salt));
    sodium_memzero(s->resp_salt, sizeof(s->resp_salt));
    ss_buf_free(&s->c_rx);
    ss_buf_free(&s->c_tx);
    ss_buf_free(&s->u_tx);
    free(s);
}

static int srv_flush_fd(srv_tcp_sess_t *s, int fd, ss_buf_t *b, bool is_client) {
    bool sent_any = false;
    while (ss_buf_readable(b) > 0) {
        ssize_t n = send(fd, ss_buf_read_ptr(b), ss_buf_readable(b), SS_SEND_FLAGS);
        if (n > 0) {
            ss_buf_consume(b, (size_t)n);
            sent_any = true;
            if (is_client) s->srv->bytes_tx += (uint64_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            if (sent_any) s->last_active_ms = ss_now_ms();
            return -1;
        }
    }
    if (sent_any) s->last_active_ms = ss_now_ms();
    return 0;
}

static int srv_pack_response_data(srv_tcp_sess_t *s, const uint8_t *data, size_t len) {
    if (len == 0) return 0;
    const ss_srv_config_t *cfg = s->srv->cfg;
    size_t off = 0;

    if (!s->resp_hdr_sent) {
        ss_crypto_random_bytes(s->resp_salt, cfg->salt_len);
        uint8_t subkey[32];
        ss2022_derive_session_subkey(s->upsk, cfg->key_len, s->resp_salt, cfg->salt_len, subkey);
        int rc = ss_aead_ctx_init(&s->tx_aead, cfg->cipher, subkey, cfg->key_len, true);
        sodium_memzero(subkey, sizeof(subkey));
        if (rc != 0) return -1;

        size_t first = (len > SS2022_MAX_CHUNK_LEN) ? SS2022_MAX_CHUNK_LEN : len;
        size_t hdr_plain_len = 1 + 8 + cfg->salt_len + 2;
        uint8_t hdr_plain[64];
        hdr_plain[0] = 0x01; /* HeaderTypeServerStream */
        ss_write_u64be(hdr_plain + 1, ss_epoch_sec());
        memcpy(hdr_plain + 9, s->req_salt, cfg->salt_len);
        ss_write_u16be(hdr_plain + 9 + cfg->salt_len, (uint16_t)first);

        uint8_t hdr_enc[64 + SS2022_AEAD_TAG_LEN];
        int enc_rc = ss_aead_encrypt_next(&s->tx_aead, hdr_plain, hdr_plain_len, hdr_enc);
        sodium_memzero(hdr_plain, sizeof(hdr_plain));
        if (enc_rc != 0) return -1;

        if (ss_buf_ensure(&s->c_tx, cfg->salt_len + hdr_plain_len + SS2022_AEAD_TAG_LEN +
                                        first + SS2022_AEAD_TAG_LEN) != 0) {
            return -1;
        }
        ss_buf_append(&s->c_tx, s->resp_salt, cfg->salt_len);
        ss_buf_append(&s->c_tx, hdr_enc, hdr_plain_len + SS2022_AEAD_TAG_LEN);
        if (ss_aead_encrypt_next(&s->tx_aead, data, first, s->c_tx.data + s->c_tx.len) != 0) return -1;
        s->c_tx.len += first + SS2022_AEAD_TAG_LEN;
        s->resp_hdr_sent = true;
        off += first;
    }

    while (off < len) {
        size_t chunk = len - off;
        if (chunk > SS2022_MAX_CHUNK_LEN) chunk = SS2022_MAX_CHUNK_LEN;
        uint8_t lp[2], le[2 + SS2022_AEAD_TAG_LEN];
        ss_write_u16be(lp, (uint16_t)chunk);
        if (ss_aead_encrypt_next(&s->tx_aead, lp, 2, le) != 0) return -1;
        if (ss_buf_ensure(&s->c_tx, sizeof(le) + chunk + SS2022_AEAD_TAG_LEN) != 0) return -1;
        ss_buf_append(&s->c_tx, le, sizeof(le));
        if (ss_aead_encrypt_next(&s->tx_aead, data + off, chunk, s->c_tx.data + s->c_tx.len) != 0) return -1;
        s->c_tx.len += chunk + SS2022_AEAD_TAG_LEN;
        off += chunk;
    }
    return 0;
}

static int srv_try_next_candidate(srv_tcp_sess_t *s);

static void srv_connect_timeout_cb(ss_loop_t *loop, ss_timer_t *t) {
    (void)loop;
    srv_tcp_sess_t *s = (srv_tcp_sess_t *)t->arg;
    if (!s || s->closing || s->u_connected) return;
    if (s->ufd >= 0) {
        ss_io_stop(s->srv->loop, &s->uio);
        close(s->ufd);
        s->ufd = -1;
    }
    if (srv_try_next_candidate(s) != 0) {
        srv_sess_close(s);
    }
}

static void srv_upstream_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    srv_tcp_sess_t *s = (srv_tcp_sess_t *)w->arg;
    if (!s || s->closing) return;

    if (!s->u_connected) {
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(s->ufd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
            ss_timer_stop(s->srv->loop, &s->connect_timer);
            ss_io_stop(s->srv->loop, &s->uio);
            close(s->ufd);
            s->ufd = -1;
            if (srv_try_next_candidate(s) != 0) {
                char tstr[320];
                ss_addr_format(&s->target, tstr, sizeof(tstr));
                LOG_DEBUG("TCP upstream connect failed -> %s: %s", tstr, strerror(err ? err : ECONNREFUSED));
                srv_sess_close(s);
            }
            return;
        }
        ss_timer_stop(s->srv->loop, &s->connect_timer);
        s->u_connected = true;
        s->last_active_ms = ss_now_ms();
    }

    if (events & SS_EV_WRITE) {
        if (srv_flush_fd(s, s->ufd, &s->u_tx, false) != 0) {
            srv_sess_close(s);
            return;
        }
        if (s->c_eof && !s->u_shut_wr && ss_buf_readable(&s->u_tx) == 0) {
            shutdown(s->ufd, SHUT_WR);
            s->u_shut_wr = true;
        }
    }

    if (events & (SS_EV_READ | SS_EV_EOF | SS_EV_ERROR)) {
        if ((events & SS_EV_ERROR) && (s->u_eof || ss_buf_readable(&s->c_tx) >= SS_TCP_HIGH_WATERMARK)) {
            if (ss_buf_readable(&s->c_tx) == 0) {
                srv_sess_close(s);
                return;
            }
            s->u_eof = true;
            s->u_shut_wr = true;
        }
        uint8_t *buf = s->srv->scratch_buf;
        size_t read_bytes = 0;
        uint64_t now_ms = 0;
        while (!s->u_eof &&
               ss_buf_readable(&s->c_tx) < SS_TCP_HIGH_WATERMARK &&
               read_bytes < SS_TCP_READ_BUDGET) {
            ssize_t n = recv(s->ufd, buf, SS2022_MAX_CHUNK_LEN, 0);
            if (n > 0) {
                read_bytes += (size_t)n;
                if (now_ms == 0) now_ms = ss_now_ms();
                s->last_active_ms = now_ms;
                if (srv_pack_response_data(s, buf, (size_t)n) != 0) {
                    srv_sess_close(s);
                    return;
                }
                if (ss_buf_readable(&s->c_tx) >= 131072 &&
                    srv_flush_fd(s, s->cfd, &s->c_tx, true) != 0) {
                    srv_sess_close(s);
                    return;
                }
            } else if (n == 0) {
                s->u_eof = true;
                break;
            } else if (errno == EINTR) {
                continue;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            } else {
                srv_sess_close(s);
                return;
            }
        }
        if (ss_buf_readable(&s->c_tx) > 0 && srv_flush_fd(s, s->cfd, &s->c_tx, true) != 0) {
            srv_sess_close(s);
            return;
        }
        if (s->u_eof && ss_buf_readable(&s->c_tx) == 0 && !s->c_shut_wr && s->cfd >= 0) {
            shutdown(s->cfd, SHUT_WR);
            s->c_shut_wr = true;
        }
    }

    if (s->u_eof && s->c_eof && ss_buf_readable(&s->c_tx) == 0 && ss_buf_readable(&s->u_tx) == 0) {
        srv_sess_close(s);
        return;
    }
    srv_sess_update_watchers(s);
}

static int srv_try_next_candidate(srv_tcp_sess_t *s) {
    while (s->candidate_idx < s->candidate_count) {
        size_t idx = s->candidate_idx++;
        const struct sockaddr *sa = (const struct sockaddr *)&s->candidates[idx];
        socklen_t slen = s->candidate_lens[idx];

        int fd = socket(sa->sa_family, SOCK_STREAM, 0);
        if (fd < 0) continue;
        ss_set_cloexec(fd);
        ss_set_nonblocking(fd);
        ss_set_nosigpipe(fd);
        ss_set_tcp_nodelay(fd);
        ss_set_tcp_keepalive(fd);

        int rc = connect(fd, sa, slen);
        if (rc == 0) {
            s->ufd = fd;
            s->u_connected = true;
            ss_io_start(s->srv->loop, &s->uio, fd, SS_EV_READ, srv_upstream_io_cb, s);
            if (ss_buf_readable(&s->u_tx) > 0 && srv_flush_fd(s, s->ufd, &s->u_tx, false) != 0) {
                return -1;
            }
            if (s->c_eof && !s->u_shut_wr && ss_buf_readable(&s->u_tx) == 0) {
                shutdown(s->ufd, SHUT_WR);
                s->u_shut_wr = true;
            }
            srv_sess_update_watchers(s);
            return 0;
        }
        if (errno == EINPROGRESS) {
            s->ufd = fd;
            s->u_connected = false;
            ss_io_start(s->srv->loop, &s->uio, fd, SS_EV_READ | SS_EV_WRITE, srv_upstream_io_cb, s);
            ss_timer_start(s->srv->loop, &s->connect_timer, SS_TCP_CONNECT_TIMEOUT_MS, false, srv_connect_timeout_cb, s);
            return 0;
        }
        close(fd);
    }
    return -1;
}

static void srv_dns_done_cb(const struct sockaddr_storage *addrs, const socklen_t *lens, size_t count, void *arg) {
    srv_tcp_sess_t *s = (srv_tcp_sess_t *)arg;
    if (!s || s->closing) return;
    s->dns_req = NULL;
    if (count == 0) {
        char tstr[320];
        ss_addr_format(&s->target, tstr, sizeof(tstr));
        LOG_DEBUG("TCP DNS resolution failed -> %s", tstr);
        srv_sess_close(s);
        return;
    }
    if (count > SS_DNS_MAX_CANDIDATES) count = SS_DNS_MAX_CANDIDATES;
    memcpy(s->candidates, addrs, count * sizeof(addrs[0]));
    memcpy(s->candidate_lens, lens, count * sizeof(lens[0]));
    s->candidate_count = count;
    s->candidate_idx = 0;
    if (srv_try_next_candidate(s) != 0) {
        srv_sess_close(s);
    }
}

static int srv_start_connect_target(srv_tcp_sess_t *s) {
    const ss_srv_config_t *cfg = s->srv->cfg;
    if (s->target.atyp == SS_ATYP_DOMAIN) {
        int fast = ss_dns_resolve_fast(s->target.u.domain, s->target.port,
                                       cfg->prefer_ipv4, cfg->ipv4_only, cfg->block_private,
                                       s->candidates, s->candidate_lens, SS_DNS_MAX_CANDIDATES);
        if (fast < 0) return -1;
        if (fast > 0) {
            s->candidate_count = (size_t)fast;
            s->candidate_idx = 0;
            return srv_try_next_candidate(s);
        }
        s->dns_req = ss_dns_resolve_async(s->srv->loop, s->target.u.domain, s->target.port,
                                          cfg->prefer_ipv4, cfg->ipv4_only, cfg->block_private,
                                          srv_dns_done_cb, s);
        return s->dns_req ? 0 : -1;
    }

    if (cfg->ipv4_only && s->target.atyp == SS_ATYP_IPV6) return -1;
    if (ss_addr_to_sockaddr(&s->target, &s->candidates[0], &s->candidate_lens[0]) != 0) return -1;
    if (cfg->block_private && ss_addr_is_private_or_loopback((const struct sockaddr *)&s->candidates[0])) {
        LOG_WARN("Blocked SSRF attempt to private/loopback target");
        return -1;
    }
    s->candidate_count = 1;
    s->candidate_idx = 0;
    return srv_try_next_candidate(s);
}

static uint16_t srv_local_port(int fd) {
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &slen) != 0) {
        return 0;
    }
    if (ss.ss_family == AF_INET) {
        return ntohs(((const struct sockaddr_in *)&ss)->sin_port);
    }
    if (ss.ss_family == AF_INET6) {
        return ntohs(((const struct sockaddr_in6 *)&ss)->sin6_port);
    }
    return 0;
}

static void srv_format_peer(int fd, char *buf, size_t len) {
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    if (getpeername(fd, (struct sockaddr *)&ss, &slen) != 0) {
        snprintf(buf, len, "unknown");
        return;
    }
    char ip[INET6_ADDRSTRLEN] = "unknown";
    uint16_t port = 0;
    bool is_v6 = false;
    if (ss.ss_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)&ss;
        inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip));
        port = ntohs(in->sin_port);
    } else if (ss.ss_family == AF_INET6) {
        static const uint8_t v4mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)&ss;
        port = ntohs(in6->sin6_port);
        if (memcmp(in6->sin6_addr.s6_addr, v4mapped, sizeof(v4mapped)) == 0) {
            struct in_addr v4;
            memcpy(&v4, &in6->sin6_addr.s6_addr[12], sizeof(v4));
            inet_ntop(AF_INET, &v4, ip, sizeof(ip));
        } else {
            inet_ntop(AF_INET6, &in6->sin6_addr, ip, sizeof(ip));
            is_v6 = true;
        }
    }
    if (is_v6) {
        snprintf(buf, len, "[%s]:%u", ip, (unsigned)port);
    } else {
        snprintf(buf, len, "%s:%u", ip, (unsigned)port);
    }
}

static int srv_process_client_rx(srv_tcp_sess_t *s) {
    const ss_srv_config_t *cfg = s->srv->cfg;
    size_t eih_len = (cfg->user_count > 0) ? 16 : ((cfg->psk_count > 1) ? ((cfg->psk_count - 1) * 16) : 0);

    while (ss_buf_readable(&s->c_rx) > 0) {
        if (s->rx_state == SRV_RX_WAIT_FIXED) {
            size_t needed = cfg->salt_len + eih_len + 11 + SS2022_AEAD_TAG_LEN;
            if (ss_buf_readable(&s->c_rx) < needed) return 0;

            const uint8_t *p = ss_buf_read_ptr(&s->c_rx);
            memcpy(s->req_salt, p, cfg->salt_len);

            const char *user_name = "default";
            if (ss2022_resolve_tcp_psk(cfg, s->req_salt, p + cfg->salt_len, eih_len, s->upsk, &user_name) != 0) {
                LOG_DEBUG("TCP EIH auth failed");
                return -1;
            }

            uint8_t subkey[32];
            ss2022_derive_session_subkey(s->upsk, cfg->key_len, s->req_salt, cfg->salt_len, subkey);
            int rc = ss_aead_ctx_init(&s->rx_aead, cfg->cipher, subkey, cfg->key_len, false);
            sodium_memzero(subkey, sizeof(subkey));
            if (rc != 0) return -1;

            uint8_t fixed[11];
            if (ss_aead_decrypt_next(&s->rx_aead, p + cfg->salt_len + eih_len,
                                     11 + SS2022_AEAD_TAG_LEN, fixed) != 0) {
                char peer[80];
                srv_format_peer(s->cfd, peer, sizeof(peer));
                LOG_WARN("TCP fixed header AEAD decrypt failed from %s (listen=%u)",
                         peer, (unsigned)srv_local_port(s->cfd));
                return -1;
            }
            uint64_t now_sec = ss_epoch_sec();
            uint64_t pkt_ts = ss_read_u64be(fixed + 1);
            if (fixed[0] != 0x00 || !ss2022_validate_timestamp(pkt_ts, now_sec)) {
                char peer[80];
                srv_format_peer(s->cfd, peer, sizeof(peer));
                uint64_t diff = (now_sec >= pkt_ts) ? (now_sec - pkt_ts) : (pkt_ts - now_sec);
                char sign = (now_sec >= pkt_ts) ? '+' : '-';
                LOG_WARN("TCP rejected invalid header type or timestamp skew from %s (listen=%u): type=0x%02x skew=%c%" PRIu64 "s",
                         peer, (unsigned)srv_local_port(s->cfd), (unsigned)fixed[0], sign, diff);
                return -1;
            }
            if (!ss_salt_filter_check_and_insert(s->srv->salt_filter, s->req_salt, cfg->salt_len, now_sec)) {
                char peer[80];
                srv_format_peer(s->cfd, peer, sizeof(peer));
                LOG_WARN("TCP rejected replayed request salt from %s (listen=%u, user=%s)",
                         peer, (unsigned)srv_local_port(s->cfd), user_name);
                return -1;
            }

            s->var_hdr_len = ss_read_u16be(fixed + 9);
            if (s->var_hdr_len < 7) { /* Min: 5B 1-char domain SOCKS addr + 2B pad_len */
                return -1;
            }
            ss_buf_consume(&s->c_rx, needed);
            s->rx_state = SRV_RX_WAIT_VAR_HDR;
        } else if (s->rx_state == SRV_RX_WAIT_VAR_HDR) {
            size_t needed = (size_t)s->var_hdr_len + SS2022_AEAD_TAG_LEN;
            if (ss_buf_readable(&s->c_rx) < needed) return 0;

            uint8_t *vplain = s->srv->scratch_buf;
            if (ss_aead_decrypt_next(&s->rx_aead, ss_buf_read_ptr(&s->c_rx), needed, vplain) != 0) {
                return -1;
            }
            ss_buf_consume(&s->c_rx, needed);

            int alen = ss_addr_decode_socks(&s->target, vplain, s->var_hdr_len);
            if (alen <= 0 || (size_t)alen + 2 > s->var_hdr_len) {
                return -1;
            }
            uint16_t pad_len = ss_read_u16be(vplain + alen);
            if (pad_len > SS2022_MAX_PADDING || (size_t)alen + 2 + pad_len > s->var_hdr_len) {
                return -1;
            }
            size_t init_off = (size_t)alen + 2 + (size_t)pad_len;
            size_t init_len = (size_t)s->var_hdr_len - init_off;
            if (pad_len == 0 && init_len == 0) {
                return -1;
            }
            if (init_len > 0 && ss_buf_append(&s->u_tx, vplain + init_off, init_len) != 0) {
                return -1;
            }

            if (srv_start_connect_target(s) != 0) {
                return -1;
            }
            s->rx_state = SRV_RX_WAIT_CHUNK_LEN;
        } else if (s->rx_state == SRV_RX_WAIT_CHUNK_LEN) {
            if (ss_buf_readable(&s->c_rx) < 2 + SS2022_AEAD_TAG_LEN) return 0;
            uint8_t lp[2];
            if (ss_aead_decrypt_next(&s->rx_aead, ss_buf_read_ptr(&s->c_rx), 2 + SS2022_AEAD_TAG_LEN, lp) != 0) {
                return -1;
            }
            ss_buf_consume(&s->c_rx, 2 + SS2022_AEAD_TAG_LEN);
            s->chunk_len = ss_read_u16be(lp);
            if (s->chunk_len == 0) return -1;
            s->rx_state = SRV_RX_WAIT_CHUNK_DATA;
        } else if (s->rx_state == SRV_RX_WAIT_CHUNK_DATA) {
            size_t needed = (size_t)s->chunk_len + SS2022_AEAD_TAG_LEN;
            if (ss_buf_readable(&s->c_rx) < needed) return 0;
            if (ss_buf_ensure(&s->u_tx, s->chunk_len) != 0) return -1;
            if (ss_aead_decrypt_next(&s->rx_aead, ss_buf_read_ptr(&s->c_rx), needed,
                                     s->u_tx.data + s->u_tx.len) != 0) {
                return -1;
            }
            s->u_tx.len += s->chunk_len;
            ss_buf_consume(&s->c_rx, needed);
            s->rx_state = SRV_RX_WAIT_CHUNK_LEN;
            if (s->u_connected && srv_flush_fd(s, s->ufd, &s->u_tx, false) != 0) {
                return -1;
            }
        }
    }
    return 0;
}

static void srv_client_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    srv_tcp_sess_t *s = (srv_tcp_sess_t *)w->arg;
    if (!s || s->closing) return;

    if (events & SS_EV_WRITE) {
        if (srv_flush_fd(s, s->cfd, &s->c_tx, true) != 0) {
            srv_sess_close(s);
            return;
        }
        if (s->u_eof && !s->c_shut_wr && ss_buf_readable(&s->c_tx) == 0) {
            shutdown(s->cfd, SHUT_WR);
            s->c_shut_wr = true;
        }
    }

    if (events & (SS_EV_READ | SS_EV_EOF | SS_EV_ERROR)) {
        if ((events & SS_EV_ERROR) && (s->c_eof || ss_buf_readable(&s->u_tx) >= SS_TCP_HIGH_WATERMARK)) {
            srv_sess_close(s);
            return;
        }
        size_t read_bytes = 0;
        uint64_t now_ms = 0;
        while (!s->c_eof &&
               ss_buf_readable(&s->u_tx) < SS_TCP_HIGH_WATERMARK &&
               read_bytes < SS_TCP_READ_BUDGET) {
            if (ss_buf_ensure(&s->c_rx, SS2022_MAX_CHUNK_LEN) != 0) {
                srv_sess_close(s);
                return;
            }
            ssize_t n = recv(s->cfd, s->c_rx.data + s->c_rx.len, SS2022_MAX_CHUNK_LEN, 0);
            if (n > 0) {
                read_bytes += (size_t)n;
                s->c_rx.len += (size_t)n;
                if (now_ms == 0) now_ms = ss_now_ms();
                s->last_active_ms = now_ms;
                s->srv->bytes_rx += (uint64_t)n;
                if (srv_process_client_rx(s) != 0) {
                    srv_sess_close(s);
                    return;
                }
            } else if (n == 0) {
                s->c_eof = true;
                if (s->u_connected && !s->u_shut_wr && ss_buf_readable(&s->u_tx) == 0) {
                    shutdown(s->ufd, SHUT_WR);
                    s->u_shut_wr = true;
                }
                if (!s->u_connected && !s->dns_req && s->ufd < 0) {
                    srv_sess_close(s);
                    return;
                }
                break;
            } else if (errno == EINTR) {
                continue;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            } else {
                srv_sess_close(s);
                return;
            }
        }
    }

    if (s->u_eof && s->c_eof && ss_buf_readable(&s->c_tx) == 0 && ss_buf_readable(&s->u_tx) == 0) {
        srv_sess_close(s);
        return;
    }
    srv_sess_update_watchers(s);
}

static void srv_tcp_accept_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    ss_tcp_server_t *srv = (ss_tcp_server_t *)w->arg;
    uint64_t now_ms = 0;

    while (1) {
#ifdef __linux__
        int cfd = accept4(srv->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
#else
        int cfd = accept(srv->listen_fd, NULL, NULL);
#endif
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (now_ms == 0) now_ms = ss_now_ms();
        if (srv->active_conns >= SS_TCP_MAX_CONNS_PER_WORKER) {
            close(cfd);
            if (now_ms - srv->last_cap_warn_ms >= 10000ULL) {
                srv->last_cap_warn_ms = now_ms;
                LOG_WARN("TCP worker reached max active connections (%u) on port %u; dropping new connection",
                         (unsigned)SS_TCP_MAX_CONNS_PER_WORKER, (unsigned)srv->cfg->port);
            }
            continue;
        }
#ifndef __linux__
        ss_set_cloexec(cfd);
        ss_set_nonblocking(cfd);
#endif
        ss_set_nosigpipe(cfd);
        ss_set_tcp_nodelay(cfd);
        ss_set_tcp_keepalive(cfd);

        srv_tcp_sess_t *s = (srv_tcp_sess_t *)calloc(1, sizeof(*s));
        if (!s) {
            close(cfd);
            continue;
        }
        s->srv = srv;
        s->cfd = cfd;
        s->ufd = -1;
        s->last_active_ms = now_ms;
        if (ss_buf_init(&s->c_rx, SS_TCP_INIT_BUF_CAP) != 0 ||
            ss_buf_init(&s->c_tx, SS_TCP_INIT_BUF_CAP) != 0 ||
            ss_buf_init(&s->u_tx, SS_TCP_INIT_BUF_CAP) != 0) {
            ss_buf_free(&s->c_rx);
            ss_buf_free(&s->c_tx);
            ss_buf_free(&s->u_tx);
            free(s);
            close(cfd);
            continue;
        }

        s->next = srv->sessions;
        if (srv->sessions) srv->sessions->prev = s;
        srv->sessions = s;
        srv->active_conns++;
        srv->total_conns++;

        ss_io_start(srv->loop, &s->cio, cfd, SS_EV_READ, srv_client_io_cb, s);
    }
}

static void srv_tcp_maint_cb(ss_loop_t *loop, ss_timer_t *t) {
    (void)loop;
    ss_tcp_server_t *srv = (ss_tcp_server_t *)t->arg;
    uint64_t now = ss_now_ms();
    uint64_t max_idle = (uint64_t)srv->cfg->tcp_timeout_sec * 1000ULL;

    srv_tcp_sess_t *cur = srv->sessions;
    while (cur) {
        srv_tcp_sess_t *next = cur->next;
        uint64_t limit = (cur->rx_state <= SRV_RX_WAIT_VAR_HDR) ? 15000ULL : max_idle;
        if (now - cur->last_active_ms > limit) {
            srv_sess_close(cur);
        }
        cur = next;
    }
}

ss_tcp_server_t *ss_tcp_server_start_with_salt_filter(ss_loop_t *loop, const ss_srv_config_t *cfg,
                                                      ss_salt_filter_t *shared_filter,
                                                      char *err, size_t err_len) {
    if (!loop || !cfg) return NULL;

    ss_addr_t laddr;
    if (ss_addr_set_host_port(&laddr, cfg->listen, cfg->port) != 0 || laddr.atyp == SS_ATYP_DOMAIN) {
        if (err) snprintf(err, err_len, "invalid listen IP '%s'", cfg->listen);
        return NULL;
    }
    struct sockaddr_storage lss;
    socklen_t llen = 0;
    ss_addr_to_sockaddr(&laddr, &lss, &llen);

    int fd = socket(lss.ss_family, SOCK_STREAM, 0);
    if (fd < 0) {
        if (err) snprintf(err, err_len, "TCP socket() failed: %s", strerror(errno));
        return NULL;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    if (lss.ss_family == AF_INET6) {
        int v6only = cfg->ipv6_only ? 1 : 0;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    }
#ifdef TCP_FASTOPEN
    if (cfg->tcp_fast_open) {
        int qlen = 256;
        setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN, &qlen, sizeof(qlen));
    }
#endif
    ss_set_cloexec(fd);
    ss_set_nonblocking(fd);

    if (bind(fd, (struct sockaddr *)&lss, llen) < 0 || listen(fd, 4096) < 0) {
        if (err) snprintf(err, err_len, "TCP bind/listen on %s:%u failed: %s", cfg->listen, cfg->port, strerror(errno));
        close(fd);
        return NULL;
    }

    ss_tcp_server_t *srv = (ss_tcp_server_t *)calloc(1, sizeof(*srv));
    if (!srv) {
        close(fd);
        return NULL;
    }
    srv->loop = loop;
    srv->cfg = cfg;
    srv->listen_fd = fd;
    if (shared_filter) {
        srv->salt_filter = shared_filter;
        srv->owns_salt_filter = false;
    } else {
        srv->salt_filter = (ss_salt_filter_t *)calloc(1, sizeof(*srv->salt_filter));
        if (!srv->salt_filter) {
            close(fd);
            free(srv);
            return NULL;
        }
        ss_salt_filter_init(srv->salt_filter);
        srv->owns_salt_filter = true;
    }

    ss_io_start(loop, &srv->listen_io, fd, SS_EV_READ, srv_tcp_accept_cb, srv);
    ss_timer_start(loop, &srv->maint_timer, 5000, true, srv_tcp_maint_cb, srv);
    return srv;
}

ss_tcp_server_t *ss_tcp_server_start(ss_loop_t *loop, const ss_srv_config_t *cfg, char *err, size_t err_len) {
    return ss_tcp_server_start_with_salt_filter(loop, cfg, NULL, err, err_len);
}

void ss_tcp_server_stop(ss_tcp_server_t *srv) {
    if (!srv) return;
    ss_timer_stop(srv->loop, &srv->maint_timer);
    if (srv->listen_fd >= 0) {
        ss_io_stop(srv->loop, &srv->listen_io);
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }
    while (srv->sessions) {
        srv_sess_close(srv->sessions);
    }
    if (srv->owns_salt_filter && srv->salt_filter) {
        ss_salt_filter_destroy(srv->salt_filter);
        free(srv->salt_filter);
        srv->salt_filter = NULL;
    }
    free(srv);
}

uint64_t ss_tcp_server_active_conns(const ss_tcp_server_t *srv) { return srv ? srv->active_conns : 0; }
uint64_t ss_tcp_server_total_conns(const ss_tcp_server_t *srv)  { return srv ? srv->total_conns : 0; }
uint64_t ss_tcp_server_bytes_tx(const ss_tcp_server_t *srv)     { return srv ? srv->bytes_tx : 0; }
uint64_t ss_tcp_server_bytes_rx(const ss_tcp_server_t *srv)     { return srv ? srv->bytes_rx : 0; }
