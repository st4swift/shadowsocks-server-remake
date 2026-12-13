#include "server/udp_relay.h"
#include "crypto/crypto_2022.h"
#include "server/dns.h"

#include <errno.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SS_UDP_MAX_SESSIONS 2048

typedef struct {
    ss_udp_server_t *srv;
    bool in_use;
    uint32_t gen; /* generation counter to validate async DNS callbacks */

    uint64_t client_sid;
    struct sockaddr_storage client_addr;
    socklen_t client_addr_len;
    uint8_t upsk[32];
    ss_replay_window_t replay;

    /* Pre-expanded crypto contexts (zero key-schedule / zero BLAKE3 KDF per QUIC packet) */
    ss_aead_ctx_t client_aead;
    ss_aead_ctx_t server_aead;
    EVP_CIPHER_CTX *upsk_ecb_enc;

    uint64_t server_sid;
    uint64_t server_pkt_id;

    /* Dedicated Full-Cone NAT outbound sockets per client session */
    int fd4;
    ss_io_t io4;
    int fd6;
    ss_io_t io6;

    uint64_t last_active_ms;
} udp_sess_t;

typedef struct {
    ss_udp_server_t *srv;
    size_t sess_idx;
    uint32_t sess_gen;
    uint8_t *payload;
    size_t payload_len;
} udp_pending_dns_t;

struct ss_udp_server {
    ss_loop_t *loop;
    const ss_srv_config_t *cfg;
    int listen_fd;
    ss_io_t listen_io;
    ss_timer_t maint_timer;

    /* Pre-expanded iPSK AES-ECB decryptor for incoming separate headers */
    EVP_CIPHER_CTX *ipsk_ecb_dec;

    udp_sess_t sessions[SS_UDP_MAX_SESSIONS];
    uint64_t active_sessions;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
};

static inline size_t sid_hash_idx(uint64_t sid) {
    sid ^= sid >> 33;
    sid *= 0xff51afd7ed558ccdULL;
    sid ^= sid >> 33;
    return (size_t)(sid & (SS_UDP_MAX_SESSIONS - 1));
}

static void udp_sess_close(udp_sess_t *s) {
    if (!s || !s->in_use) return;
    if (s->fd4 >= 0) {
        ss_io_stop(s->srv->loop, &s->io4);
        close(s->fd4);
        s->fd4 = -1;
    }
    if (s->fd6 >= 0) {
        ss_io_stop(s->srv->loop, &s->io6);
        close(s->fd6);
        s->fd6 = -1;
    }
    ss_aead_ctx_free(&s->client_aead);
    ss_aead_ctx_free(&s->server_aead);
    if (s->upsk_ecb_enc) {
        EVP_CIPHER_CTX_free(s->upsk_ecb_enc);
        s->upsk_ecb_enc = NULL;
    }
    if (s->srv->active_sessions > 0) s->srv->active_sessions--;
    sodium_memzero(s->upsk, sizeof(s->upsk));
    uint32_t next_gen = s->gen + 1;
    memset(s, 0, sizeof(*s));
    s->gen = next_gen;
    s->fd4 = -1;
    s->fd6 = -1;
}

static void udp_upstream_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    udp_sess_t *s = (udp_sess_t *)w->arg;
    if (!s || !s->in_use) return;
    const ss_srv_config_t *cfg = s->srv->cfg;

    static _Thread_local uint8_t ubuf[65536];
    static _Thread_local uint8_t body[65536];
    static _Thread_local uint8_t wire[65536];

    uint64_t now_ms = ss_now_ms();
    uint64_t now_sec = ss_epoch_sec();

    while (1) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(w->fd, ubuf, sizeof(ubuf), 0, (struct sockaddr *)&from, &flen);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        s->last_active_ms = now_ms;

        ss_addr_t src;
        if (ss_addr_from_sockaddr(&src, (const struct sockaddr *)&from) != 0) continue;
        uint8_t addr_enc[270];
        int alen = ss_addr_encode_socks(&src, addr_enc, sizeof(addr_enc));
        if (alen <= 0) continue;

        uint16_t pad_len = (src.port == 53 && (size_t)n < 900) ? ss_crypto_random_range(1, 32) : 0;
        uint64_t spkt_id = s->server_pkt_id++;
        size_t rb = 0;

        if (cfg->cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
            if (24 + 16 + 16 + 1 + 8 + 8 + 2 + pad_len + (size_t)alen + (size_t)n > sizeof(wire)) continue;
            ss_write_u64be(body + rb, s->server_sid);  rb += 8;
            ss_write_u64be(body + rb, spkt_id);        rb += 8;
            body[rb++] = 0x01; /* HeaderTypeServerPacket */
            ss_write_u64be(body + rb, now_sec);        rb += 8;
            ss_write_u64be(body + rb, s->client_sid);  rb += 8;
            ss_write_u16be(body + rb, pad_len);        rb += 2;
            if (pad_len > 0) {
                ss_crypto_random_bytes(body + rb, pad_len);
                rb += pad_len;
            }
            memcpy(body + rb, addr_enc, (size_t)alen); rb += (size_t)alen;
            memcpy(body + rb, ubuf, (size_t)n);        rb += (size_t)n;

            ss_crypto_random_bytes(wire, SS2022_XCHACHA_NONCE_LEN);
            if (ss_aead_oneshot_encrypt(cfg->cipher, s->upsk, 32,
                                        wire, SS2022_XCHACHA_NONCE_LEN,
                                        body, rb, wire + SS2022_XCHACHA_NONCE_LEN) == 0) {
                size_t wlen = SS2022_XCHACHA_NONCE_LEN + rb + SS2022_AEAD_TAG_LEN;
                ssize_t sent = sendto(s->srv->listen_fd, wire, wlen, SS_SEND_FLAGS,
                                      (const struct sockaddr *)&s->client_addr, s->client_addr_len);
                if (sent > 0) s->srv->bytes_tx += (uint64_t)sent;
            }
        } else {
            if (16 + 16 + 1 + 8 + 8 + 2 + pad_len + (size_t)alen + (size_t)n > sizeof(wire)) continue;
            uint8_t sep_plain[16];
            ss_write_u64be(sep_plain, s->server_sid);
            ss_write_u64be(sep_plain + 8, spkt_id);
            if (ss2022_aes_ecb_block_ctx(s->upsk_ecb_enc, true, sep_plain, wire) != 0) continue;

            body[rb++] = 0x01;
            ss_write_u64be(body + rb, now_sec);        rb += 8;
            ss_write_u64be(body + rb, s->client_sid);  rb += 8;
            ss_write_u16be(body + rb, pad_len);        rb += 2;
            if (pad_len > 0) {
                ss_crypto_random_bytes(body + rb, pad_len);
                rb += pad_len;
            }
            memcpy(body + rb, addr_enc, (size_t)alen); rb += (size_t)alen;
            memcpy(body + rb, ubuf, (size_t)n);        rb += (size_t)n;

            if (ss_aead_encrypt_with_nonce(&s->server_aead, sep_plain + 4, body, rb, wire + 16) == 0) {
                size_t wlen = 16 + rb + SS2022_AEAD_TAG_LEN;
                ssize_t sent = sendto(s->srv->listen_fd, wire, wlen, SS_SEND_FLAGS,
                                      (const struct sockaddr *)&s->client_addr, s->client_addr_len);
                if (sent > 0) s->srv->bytes_tx += (uint64_t)sent;
            }
        }
    }
}

static udp_sess_t *udp_find_sess(ss_udp_server_t *srv, uint64_t client_sid) {
    size_t start = sid_hash_idx(client_sid);
    for (size_t probe = 0; probe < 16; probe++) {
        udp_sess_t *s = &srv->sessions[(start + probe) & (SS_UDP_MAX_SESSIONS - 1)];
        if (s->in_use && s->client_sid == client_sid) {
            return s;
        }
    }
    return NULL;
}

static udp_sess_t *udp_create_sess(ss_udp_server_t *srv,
                                   uint64_t client_sid,
                                   const struct sockaddr_storage *from,
                                   socklen_t flen,
                                   const uint8_t upsk[32]) {
    size_t start = sid_hash_idx(client_sid);
    udp_sess_t *slot = NULL;
    udp_sess_t *oldest = NULL;
    uint64_t oldest_ms = UINT64_MAX;

    for (size_t probe = 0; probe < 16; probe++) {
        udp_sess_t *s = &srv->sessions[(start + probe) & (SS_UDP_MAX_SESSIONS - 1)];
        if (!s->in_use) {
            slot = s;
            break;
        }
        if (s->last_active_ms < oldest_ms) {
            oldest_ms = s->last_active_ms;
            oldest = s;
        }
    }
    if (!slot && oldest) {
        udp_sess_close(oldest);
        slot = oldest;
    }
    if (!slot) return NULL;

    const ss_srv_config_t *cfg = srv->cfg;
    uint32_t gen = slot->gen + 1;
    memset(slot, 0, sizeof(*slot));
    slot->srv = srv;
    slot->in_use = true;
    slot->gen = gen;
    slot->fd4 = -1;
    slot->fd6 = -1;
    slot->client_sid = client_sid;
    slot->client_addr = *from;
    slot->client_addr_len = flen;
    memcpy(slot->upsk, upsk, cfg->key_len);
    ss_replay_window_init(&slot->replay);

    uint8_t csid_b[8], ssid_b[8];
    ss_write_u64be(csid_b, client_sid);
    ss_crypto_random_bytes(ssid_b, 8);
    slot->server_sid = ss_read_u64be(ssid_b);

    if (cfg->cipher != SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        uint8_t c_subkey[32], s_subkey[32];
        ss2022_derive_session_subkey(upsk, cfg->key_len, csid_b, 8, c_subkey);
        ss2022_derive_session_subkey(upsk, cfg->key_len, ssid_b, 8, s_subkey);
        int rc1 = ss_aead_ctx_init(&slot->client_aead, cfg->cipher, c_subkey, cfg->key_len, false);
        int rc2 = ss_aead_ctx_init(&slot->server_aead, cfg->cipher, s_subkey, cfg->key_len, true);
        slot->upsk_ecb_enc = ss2022_aes_ecb_ctx_new(upsk, cfg->key_len, true);
        sodium_memzero(c_subkey, sizeof(c_subkey));
        sodium_memzero(s_subkey, sizeof(s_subkey));
        if (rc1 != 0 || rc2 != 0 || !slot->upsk_ecb_enc) {
            udp_sess_close(slot);
            return NULL;
        }
    }

    slot->last_active_ms = ss_now_ms();
    srv->active_sessions++;
    return slot;
}

static void udp_send_outbound(ss_udp_server_t *srv, udp_sess_t *sess,
                              const struct sockaddr_storage *dst_ss, socklen_t dst_len,
                              const uint8_t *udata, size_t udata_len) {
    int *pfd = (dst_ss->ss_family == AF_INET6) ? &sess->fd6 : &sess->fd4;
    ss_io_t *pio = (dst_ss->ss_family == AF_INET6) ? &sess->io6 : &sess->io4;
    if (*pfd < 0) {
        int fd = socket(dst_ss->ss_family, SOCK_DGRAM, 0);
        if (fd < 0) return;
        ss_set_cloexec(fd);
        ss_set_nonblocking(fd);
        int buf_sz = srv->cfg->udp_buf_size / 2;
        if (buf_sz < 2 * 1024 * 1024) buf_sz = 2 * 1024 * 1024;
        ss_tune_udp_buffers(fd, buf_sz);
        *pfd = fd;
        ss_io_start(srv->loop, pio, fd, SS_EV_READ, udp_upstream_io_cb, sess);
    }
    ssize_t unused = sendto(*pfd, udata, udata_len, SS_SEND_FLAGS, (const struct sockaddr *)dst_ss, dst_len);
    (void)unused;
}

static void udp_dns_done_cb(const struct sockaddr_storage *addrs, const socklen_t *lens, size_t count, void *arg) {
    udp_pending_dns_t *p = (udp_pending_dns_t *)arg;
    if (!p) return;
    if (count > 0 && p->srv && p->sess_idx < SS_UDP_MAX_SESSIONS) {
        udp_sess_t *sess = &p->srv->sessions[p->sess_idx];
        if (sess->in_use && sess->gen == p->sess_gen) {
            sess->last_active_ms = ss_now_ms();
            udp_send_outbound(p->srv, sess, &addrs[0], lens[0], p->payload, p->payload_len);
        }
    }
    free(p->payload);
    free(p);
}

static void udp_listen_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    ss_udp_server_t *srv = (ss_udp_server_t *)w->arg;
    const ss_srv_config_t *cfg = srv->cfg;
    size_t eih_len = (cfg->user_count > 0) ? 16 : ((cfg->psk_count > 1) ? ((cfg->psk_count - 1) * 16) : 0);

    static _Thread_local uint8_t pkt[65536];
    static _Thread_local uint8_t plain[65536];

    uint64_t now_ms = ss_now_ms();
    uint64_t now_sec = ss_epoch_sec();

    while (1) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(srv->listen_fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&from, &flen);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        srv->bytes_rx += (uint64_t)n;
        size_t pkt_len = (size_t)n;

        uint64_t client_sid = 0, pkt_id = 0;
        uint8_t upsk[32];
        size_t pos = 0, plain_len = 0;
        udp_sess_t *sess = NULL;

        if (cfg->cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
            if (pkt_len < SS2022_XCHACHA_NONCE_LEN + SS2022_AEAD_TAG_LEN + 27) continue;
            memcpy(upsk, cfg->psks[cfg->psk_count - 1], 32);
            plain_len = pkt_len - SS2022_XCHACHA_NONCE_LEN - SS2022_AEAD_TAG_LEN;
            if (ss_aead_oneshot_decrypt(cfg->cipher, upsk, 32,
                                        pkt, SS2022_XCHACHA_NONCE_LEN,
                                        pkt + SS2022_XCHACHA_NONCE_LEN,
                                        pkt_len - SS2022_XCHACHA_NONCE_LEN, plain) != 0) {
                continue;
            }
            client_sid = ss_read_u64be(plain);
            pkt_id = ss_read_u64be(plain + 8);
            pos = 16;
            sess = udp_find_sess(srv, client_sid);
        } else {
            if (pkt_len < 16 + eih_len + SS2022_AEAD_TAG_LEN + 15) continue;
            uint8_t sep_plain[16];
            if (ss2022_aes_ecb_block_ctx(srv->ipsk_ecb_dec, false, pkt, sep_plain) != 0) continue;

            client_sid = ss_read_u64be(sep_plain);
            pkt_id = ss_read_u64be(sep_plain + 8);
            plain_len = pkt_len - 16 - eih_len - SS2022_AEAD_TAG_LEN;

            /* Fast path: existing session reuses pre-expanded AES-GCM context (no BLAKE3 KDF, no key schedule!) */
            sess = udp_find_sess(srv, client_sid);
            if (sess) {
                if (ss_aead_decrypt_with_nonce(&sess->client_aead, sep_plain + 4,
                                               pkt + 16 + eih_len, pkt_len - 16 - eih_len, plain) != 0) {
                    continue;
                }
            } else {
                if (ss2022_resolve_udp_psk(cfg, sep_plain, pkt + 16, eih_len, upsk, NULL) != 0) continue;
                uint8_t c_subkey[32];
                ss2022_derive_session_subkey(upsk, cfg->key_len, sep_plain, 8, c_subkey);
                int dec_rc = ss_aead_oneshot_decrypt(cfg->cipher, c_subkey, cfg->key_len,
                                                     sep_plain + 4, SS2022_AEAD_NONCE_LEN,
                                                     pkt + 16 + eih_len,
                                                     pkt_len - 16 - eih_len, plain);
                sodium_memzero(c_subkey, sizeof(c_subkey));
                if (dec_rc != 0) {
                    sodium_memzero(upsk, sizeof(upsk));
                    continue;
                }
            }
            pos = 0;
        }

        if (plain_len < pos + 11) {
            sodium_memzero(upsk, sizeof(upsk));
            continue;
        }
        uint8_t mtype = plain[pos++];
        uint64_t ts = ss_read_u64be(plain + pos); pos += 8;
        uint16_t pad_len = ss_read_u16be(plain + pos); pos += 2;
        if (mtype != 0x00 || !ss2022_validate_timestamp(ts, now_sec)) {
            sodium_memzero(upsk, sizeof(upsk));
            continue;
        }
        if (pad_len > SS2022_MAX_PADDING || plain_len < pos + pad_len) {
            sodium_memzero(upsk, sizeof(upsk));
            continue;
        }
        pos += pad_len;

        ss_addr_t target;
        int alen = ss_addr_decode_socks(&target, plain + pos, plain_len - pos);
        if (alen <= 0) {
            sodium_memzero(upsk, sizeof(upsk));
            continue;
        }
        pos += (size_t)alen;

        if (!sess) {
            sess = udp_create_sess(srv, client_sid, &from, flen, upsk);
        } else {
            sess->client_addr = from;
            sess->client_addr_len = flen;
        }
        sodium_memzero(upsk, sizeof(upsk));
        if (!sess) continue;
        if (!ss_replay_window_accept(&sess->replay, pkt_id)) continue;
        sess->last_active_ms = now_ms;

        const uint8_t *udata = plain + pos;
        size_t udata_len = plain_len - pos;

        struct sockaddr_storage dst_ss;
        socklen_t dst_len = 0;
        if (target.atyp == SS_ATYP_DOMAIN) {
            int fast = ss_dns_resolve_fast(target.u.domain, target.port,
                                           cfg->prefer_ipv4, cfg->ipv4_only, cfg->block_private,
                                           &dst_ss, &dst_len, 1);
            if (fast < 0) continue;
            if (fast == 0) {
                /* Non-blocking async DNS so UDP domain miss never stalls the event loop! */
                udp_pending_dns_t *p = (udp_pending_dns_t *)calloc(1, sizeof(*p));
                if (!p) continue;
                p->srv = srv;
                p->sess_idx = (size_t)(sess - srv->sessions);
                p->sess_gen = sess->gen;
                p->payload_len = udata_len;
                if (udata_len > 0) {
                    p->payload = (uint8_t *)malloc(udata_len);
                    if (!p->payload) { free(p); continue; }
                    memcpy(p->payload, udata, udata_len);
                }
                if (!ss_dns_resolve_async(srv->loop, target.u.domain, target.port,
                                          cfg->prefer_ipv4, cfg->ipv4_only, cfg->block_private,
                                          udp_dns_done_cb, p)) {
                    free(p->payload);
                    free(p);
                }
                continue;
            }
        } else {
            if (cfg->ipv4_only && target.atyp == SS_ATYP_IPV6) continue;
            if (ss_addr_to_sockaddr(&target, &dst_ss, &dst_len) != 0) continue;
            if (cfg->block_private && ss_addr_is_private_or_loopback((const struct sockaddr *)&dst_ss)) continue;
        }

        udp_send_outbound(srv, sess, &dst_ss, dst_len, udata, udata_len);
    }
}

static void udp_maint_cb(ss_loop_t *loop, ss_timer_t *t) {
    (void)loop;
    ss_udp_server_t *srv = (ss_udp_server_t *)t->arg;
    uint64_t now = ss_now_ms();
    uint64_t max_idle = (uint64_t)srv->cfg->udp_timeout_sec * 1000ULL;
    for (size_t i = 0; i < SS_UDP_MAX_SESSIONS; i++) {
        if (srv->sessions[i].in_use && (now - srv->sessions[i].last_active_ms > max_idle)) {
            udp_sess_close(&srv->sessions[i]);
        }
    }
}

ss_udp_server_t *ss_udp_server_start(ss_loop_t *loop, const ss_srv_config_t *cfg, char *err, size_t err_len) {
    if (!loop || !cfg) return NULL;

    ss_addr_t laddr;
    if (ss_addr_set_host_port(&laddr, cfg->listen, cfg->port) != 0 || laddr.atyp == SS_ATYP_DOMAIN) {
        if (err) snprintf(err, err_len, "invalid UDP listen IP '%s'", cfg->listen);
        return NULL;
    }
    struct sockaddr_storage lss;
    socklen_t llen = 0;
    ss_addr_to_sockaddr(&laddr, &lss, &llen);

    int fd = socket(lss.ss_family, SOCK_DGRAM, 0);
    if (fd < 0) {
        if (err) snprintf(err, err_len, "UDP socket() failed: %s", strerror(errno));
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
    ss_set_cloexec(fd);
    ss_set_nonblocking(fd);
    ss_tune_udp_buffers(fd, cfg->udp_buf_size);

    if (bind(fd, (struct sockaddr *)&lss, llen) < 0) {
        if (err) snprintf(err, err_len, "UDP bind on %s:%u failed: %s", cfg->listen, cfg->port, strerror(errno));
        close(fd);
        return NULL;
    }

    ss_udp_server_t *srv = (ss_udp_server_t *)calloc(1, sizeof(*srv));
    if (!srv) {
        close(fd);
        return NULL;
    }
    srv->loop = loop;
    srv->cfg = cfg;
    srv->listen_fd = fd;
    if (cfg->cipher != SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        srv->ipsk_ecb_dec = ss2022_aes_ecb_ctx_new(cfg->psks[0], cfg->key_len, false);
        if (!srv->ipsk_ecb_dec) {
            close(fd);
            free(srv);
            return NULL;
        }
    }
    for (size_t i = 0; i < SS_UDP_MAX_SESSIONS; i++) {
        srv->sessions[i].fd4 = -1;
        srv->sessions[i].fd6 = -1;
    }
    ss_io_start(loop, &srv->listen_io, fd, SS_EV_READ, udp_listen_io_cb, srv);
    ss_timer_start(loop, &srv->maint_timer, 5000, true, udp_maint_cb, srv);
    return srv;
}

void ss_udp_server_stop(ss_udp_server_t *srv) {
    if (!srv) return;
    ss_timer_stop(srv->loop, &srv->maint_timer);
    if (srv->listen_fd >= 0) {
        ss_io_stop(srv->loop, &srv->listen_io);
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }
    for (size_t i = 0; i < SS_UDP_MAX_SESSIONS; i++) {
        if (srv->sessions[i].in_use) {
            udp_sess_close(&srv->sessions[i]);
        }
    }
    if (srv->ipsk_ecb_dec) {
        EVP_CIPHER_CTX_free(srv->ipsk_ecb_dec);
        srv->ipsk_ecb_dec = NULL;
    }
    free(srv);
}

uint64_t ss_udp_server_active_sessions(const ss_udp_server_t *srv) { return srv ? srv->active_sessions : 0; }
uint64_t ss_udp_server_bytes_tx(const ss_udp_server_t *srv)        { return srv ? srv->bytes_tx : 0; }
uint64_t ss_udp_server_bytes_rx(const ss_udp_server_t *srv)        { return srv ? srv->bytes_rx : 0; }
