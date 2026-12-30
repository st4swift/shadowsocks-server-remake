#include "server/udp_relay.h"
#include "crypto/crypto_2022.h"
#include "server/dns.h"

#include <errno.h>
#include <pthread.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SS_UDP_MAX_SESSIONS    2048
#define SS_UDP_MAX_PENDING_DNS 256
#define SS_UDP_BATCH_SIZE      32
#define SS_UDP_TICK_BUDGET     256
#define SS_UDP_MAX_PKT         65536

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

typedef struct udp_pending_dns {
    ss_udp_server_t *srv;
    ss_dns_req_t *dns_req;
    struct udp_pending_dns *prev;
    struct udp_pending_dns *next;
    size_t sess_idx;
    uint32_t sess_gen;
    uint8_t *payload;
    size_t payload_len;
} udp_pending_dns_t;

#ifdef __linux__
typedef struct {
    uint8_t rx_bufs[SS_UDP_BATCH_SIZE][SS_UDP_MAX_PKT];
    struct sockaddr_storage rx_addrs[SS_UDP_BATCH_SIZE];
    struct iovec rx_iovs[SS_UDP_BATCH_SIZE];
    struct mmsghdr rx_msgs[SS_UDP_BATCH_SIZE];

    uint8_t body[SS_UDP_MAX_PKT];
    uint8_t plain[SS_UDP_MAX_PKT];
    uint8_t tx_bufs[SS_UDP_BATCH_SIZE][SS_UDP_MAX_PKT];
    struct iovec tx_iovs[SS_UDP_BATCH_SIZE];
    struct mmsghdr tx_msgs[SS_UDP_BATCH_SIZE];
} udp_io_batch_t;
#else
typedef struct {
    uint8_t ubuf[SS_UDP_MAX_PKT];
    uint8_t body[SS_UDP_MAX_PKT];
    uint8_t wire[SS_UDP_MAX_PKT];
    uint8_t pkt[SS_UDP_MAX_PKT];
    uint8_t plain[SS_UDP_MAX_PKT];
} udp_io_batch_t;
#endif

struct ss_udp_server {
    ss_loop_t *loop;
    const ss_srv_config_t *cfg;
    int listen_fd;
    ss_io_t listen_io;
    ss_timer_t maint_timer;

    /* Pre-expanded iPSK AES-ECB decryptor for incoming separate headers */
    EVP_CIPHER_CTX *ipsk_ecb_dec;

    /* Heap-allocated scratch/batch IO buffers (keeps ELF .tbss tiny for helper threads) */
    udp_io_batch_t *io_batch;

    /* Tracked in-flight async DNS lookups so stop() cancels them cleanly without UAF */
    udp_pending_dns_t *pending_dns;
    size_t pending_dns_count;

    udp_sess_t sessions[SS_UDP_MAX_SESSIONS];
    uint64_t active_sessions;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t tx_drops;
};

/* Share one ~4 MiB udp_io_batch_t per event loop across all UDP listeners on that worker */
typedef struct udp_batch_node {
    ss_loop_t *loop;
    udp_io_batch_t *batch;
    size_t refcnt;
    struct udp_batch_node *next;
} udp_batch_node_t;

static pthread_mutex_t g_udp_batch_mu = PTHREAD_MUTEX_INITIALIZER;
static udp_batch_node_t *g_udp_batch_list = NULL;

static udp_io_batch_t *udp_batch_acquire(ss_loop_t *loop) {
    pthread_mutex_lock(&g_udp_batch_mu);
    for (udp_batch_node_t *n = g_udp_batch_list; n; n = n->next) {
        if (n->loop == loop) {
            n->refcnt++;
            udp_io_batch_t *b = n->batch;
            pthread_mutex_unlock(&g_udp_batch_mu);
            return b;
        }
    }
    udp_batch_node_t *node = (udp_batch_node_t *)calloc(1, sizeof(*node));
    udp_io_batch_t *batch = (udp_io_batch_t *)calloc(1, sizeof(*batch));
    if (!node || !batch) {
        free(node);
        free(batch);
        pthread_mutex_unlock(&g_udp_batch_mu);
        return NULL;
    }
    node->loop = loop;
    node->batch = batch;
    node->refcnt = 1;
    node->next = g_udp_batch_list;
    g_udp_batch_list = node;
    pthread_mutex_unlock(&g_udp_batch_mu);
    return batch;
}

static void udp_batch_release(ss_loop_t *loop) {
    pthread_mutex_lock(&g_udp_batch_mu);
    udp_batch_node_t **pp = &g_udp_batch_list;
    while (*pp) {
        udp_batch_node_t *n = *pp;
        if (n->loop == loop) {
            if (--n->refcnt == 0) {
                *pp = n->next;
                free(n->batch);
                free(n);
            }
            break;
        }
        pp = &n->next;
    }
    pthread_mutex_unlock(&g_udp_batch_mu);
}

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

static size_t udp_encode_upstream_packet(udp_sess_t *s,
                                         const struct sockaddr *from,
                                         const uint8_t *ubuf,
                                         size_t ulen,
                                         uint64_t now_sec,
                                         uint8_t *body,
                                         uint8_t *wire,
                                         size_t wire_cap) {
    const ss_srv_config_t *cfg = s->srv->cfg;
    ss_addr_t src;
    if (ss_addr_from_sockaddr(&src, from) != 0) return 0;

    uint8_t addr_enc[270];
    int alen = ss_addr_encode_socks(&src, addr_enc, sizeof(addr_enc));
    if (alen <= 0) return 0;

    if (s->server_pkt_id == UINT64_MAX) return 0;
    uint16_t pad_len = (src.port == 53 && ulen < 900) ? ss_crypto_random_range(1, 32) : 0;
    uint64_t spkt_id = s->server_pkt_id++;
    size_t rb = 0;

    if (cfg->cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        if (24 + 16 + 16 + 1 + 8 + 8 + 2 + pad_len + (size_t)alen + ulen > wire_cap) return 0;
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
        memcpy(body + rb, ubuf, ulen);             rb += ulen;

        ss_crypto_random_bytes(wire, SS2022_XCHACHA_NONCE_LEN);
        if (ss_aead_oneshot_encrypt(cfg->cipher, s->upsk, 32,
                                    wire, SS2022_XCHACHA_NONCE_LEN,
                                    body, rb, wire + SS2022_XCHACHA_NONCE_LEN) != 0) {
            return 0;
        }
        return SS2022_XCHACHA_NONCE_LEN + rb + SS2022_AEAD_TAG_LEN;
    }

    if (16 + 16 + 1 + 8 + 8 + 2 + pad_len + (size_t)alen + ulen > wire_cap) return 0;
    uint8_t sep_plain[16];
    ss_write_u64be(sep_plain, s->server_sid);
    ss_write_u64be(sep_plain + 8, spkt_id);
    if (ss2022_aes_ecb_block_ctx(s->upsk_ecb_enc, true, sep_plain, wire) != 0) return 0;

    body[rb++] = 0x01;
    ss_write_u64be(body + rb, now_sec);        rb += 8;
    ss_write_u64be(body + rb, s->client_sid);  rb += 8;
    ss_write_u16be(body + rb, pad_len);        rb += 2;
    if (pad_len > 0) {
        ss_crypto_random_bytes(body + rb, pad_len);
        rb += pad_len;
    }
    memcpy(body + rb, addr_enc, (size_t)alen); rb += (size_t)alen;
    memcpy(body + rb, ubuf, ulen);             rb += ulen;

    if (ss_aead_encrypt_with_nonce(&s->server_aead, sep_plain + 4, body, rb, wire + 16) != 0) {
        return 0;
    }
    return 16 + rb + SS2022_AEAD_TAG_LEN;
}

static void udp_upstream_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    udp_sess_t *s = (udp_sess_t *)w->arg;
    if (!s || !s->in_use) return;

    udp_io_batch_t *io = s->srv->io_batch;
    uint64_t now_ms = ss_now_ms();
    uint64_t now_sec = ss_epoch_sec();

#ifdef __linux__
    size_t processed = 0;
    while (processed < SS_UDP_TICK_BUDGET) {
        size_t want = SS_UDP_TICK_BUDGET - processed;
        if (want > SS_UDP_BATCH_SIZE) want = SS_UDP_BATCH_SIZE;

        for (size_t i = 0; i < want; i++) {
            io->rx_iovs[i].iov_base = io->rx_bufs[i];
            io->rx_iovs[i].iov_len = SS_UDP_MAX_PKT;
            memset(&io->rx_msgs[i], 0, sizeof(io->rx_msgs[i]));
            io->rx_msgs[i].msg_hdr.msg_iov = &io->rx_iovs[i];
            io->rx_msgs[i].msg_hdr.msg_iovlen = 1;
            io->rx_msgs[i].msg_hdr.msg_name = &io->rx_addrs[i];
            io->rx_msgs[i].msg_hdr.msg_namelen = sizeof(io->rx_addrs[i]);
        }

        int nrecv = recvmmsg(w->fd, io->rx_msgs, (unsigned int)want, MSG_DONTWAIT, NULL);
        if (nrecv <= 0) {
            if (nrecv < 0 && errno == EINTR) continue;
            break;
        }
        s->last_active_ms = now_ms;
        processed += (size_t)nrecv;

        unsigned int out_n = 0;
        for (int i = 0; i < nrecv; i++) {
            size_t plen = io->rx_msgs[i].msg_len;
            if (plen == 0) continue;
            size_t wlen = udp_encode_upstream_packet(s, (const struct sockaddr *)&io->rx_addrs[i],
                                                     io->rx_bufs[i], plen, now_sec,
                                                     io->body, io->tx_bufs[out_n], SS_UDP_MAX_PKT);
            if (wlen == 0) continue;
            io->tx_iovs[out_n].iov_base = io->tx_bufs[out_n];
            io->tx_iovs[out_n].iov_len = wlen;
            memset(&io->tx_msgs[out_n], 0, sizeof(io->tx_msgs[out_n]));
            io->tx_msgs[out_n].msg_hdr.msg_iov = &io->tx_iovs[out_n];
            io->tx_msgs[out_n].msg_hdr.msg_iovlen = 1;
            io->tx_msgs[out_n].msg_hdr.msg_name = &s->client_addr;
            io->tx_msgs[out_n].msg_hdr.msg_namelen = s->client_addr_len;
            out_n++;
        }

        if (out_n > 0) {
            int nsent;
            do {
                nsent = sendmmsg(s->srv->listen_fd, io->tx_msgs, out_n, SS_SEND_FLAGS);
            } while (nsent < 0 && errno == EINTR);
            if (nsent > 0) {
                for (int i = 0; i < nsent; i++) {
                    s->srv->bytes_tx += (uint64_t)io->tx_msgs[i].msg_len;
                }
                if ((unsigned int)nsent < out_n) {
                    s->srv->tx_drops += (uint64_t)(out_n - (unsigned int)nsent);
                }
            } else {
                s->srv->tx_drops += (uint64_t)out_n;
            }
        }

        if ((size_t)nrecv < want) break;
    }
#else
    size_t processed = 0;
    while (processed < SS_UDP_TICK_BUDGET) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(w->fd, io->ubuf, sizeof(io->ubuf), 0, (struct sockaddr *)&from, &flen);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        processed++;
        s->last_active_ms = now_ms;

        size_t wlen = udp_encode_upstream_packet(s, (const struct sockaddr *)&from,
                                                 io->ubuf, (size_t)n, now_sec,
                                                 io->body, io->wire, sizeof(io->wire));
        if (wlen > 0) {
            ssize_t sent = sendto(s->srv->listen_fd, io->wire, wlen, SS_SEND_FLAGS,
                                  (const struct sockaddr *)&s->client_addr, s->client_addr_len);
            if (sent > 0) {
                s->srv->bytes_tx += (uint64_t)sent;
            } else {
                s->srv->tx_drops++;
            }
        }
    }
#endif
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
    ssize_t sent = sendto(*pfd, udata, udata_len, SS_SEND_FLAGS, (const struct sockaddr *)dst_ss, dst_len);
    if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS)) {
        srv->tx_drops++;
    }
}

static void udp_pending_unlink(udp_pending_dns_t *p) {
    if (!p || !p->srv) return;
    if (p->prev) p->prev->next = p->next;
    else p->srv->pending_dns = p->next;
    if (p->next) p->next->prev = p->prev;
    if (p->srv->pending_dns_count > 0) p->srv->pending_dns_count--;
    p->prev = NULL;
    p->next = NULL;
}

static void udp_dns_done_cb(const struct sockaddr_storage *addrs, const socklen_t *lens, size_t count, void *arg) {
    udp_pending_dns_t *p = (udp_pending_dns_t *)arg;
    if (!p) return;
    p->dns_req = NULL;
    udp_pending_unlink(p);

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

static void udp_process_client_packet(ss_udp_server_t *srv,
                                      size_t eih_len,
                                      const uint8_t *pkt,
                                      size_t pkt_len,
                                      const struct sockaddr_storage *from,
                                      socklen_t flen,
                                      uint64_t now_ms,
                                      uint64_t now_sec,
                                      uint8_t *plain) {
    const ss_srv_config_t *cfg = srv->cfg;
    uint64_t client_sid = 0, pkt_id = 0;
    uint8_t upsk[32];
    bool has_upsk = false;
    size_t pos = 0, plain_len = 0;
    udp_sess_t *sess = NULL;

    if (cfg->cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        if (pkt_len < SS2022_XCHACHA_NONCE_LEN + SS2022_AEAD_TAG_LEN + 27) return;
        memcpy(upsk, cfg->psks[cfg->psk_count - 1], 32);
        has_upsk = true;
        plain_len = pkt_len - SS2022_XCHACHA_NONCE_LEN - SS2022_AEAD_TAG_LEN;
        if (ss_aead_oneshot_decrypt(cfg->cipher, upsk, 32,
                                    pkt, SS2022_XCHACHA_NONCE_LEN,
                                    pkt + SS2022_XCHACHA_NONCE_LEN,
                                    pkt_len - SS2022_XCHACHA_NONCE_LEN, plain) != 0) {
            sodium_memzero(upsk, sizeof(upsk));
            return;
        }
        client_sid = ss_read_u64be(plain);
        pkt_id = ss_read_u64be(plain + 8);
        pos = 16;
        sess = udp_find_sess(srv, client_sid);
    } else {
        if (pkt_len < 16 + eih_len + SS2022_AEAD_TAG_LEN + 15) return;
        uint8_t sep_plain[16];
        if (ss2022_aes_ecb_block_ctx(srv->ipsk_ecb_dec, false, pkt, sep_plain) != 0) return;

        client_sid = ss_read_u64be(sep_plain);
        pkt_id = ss_read_u64be(sep_plain + 8);
        plain_len = pkt_len - 16 - eih_len - SS2022_AEAD_TAG_LEN;

        /* Fast path: existing session reuses pre-expanded AES-GCM context (no BLAKE3 KDF, no key schedule!) */
        sess = udp_find_sess(srv, client_sid);
        if (sess) {
            if (ss_aead_decrypt_with_nonce(&sess->client_aead, sep_plain + 4,
                                           pkt + 16 + eih_len, pkt_len - 16 - eih_len, plain) != 0) {
                return;
            }
        } else {
            if (ss2022_resolve_udp_psk(cfg, sep_plain, pkt + 16, eih_len, upsk, NULL) != 0) return;
            has_upsk = true;
            uint8_t c_subkey[32];
            ss2022_derive_session_subkey(upsk, cfg->key_len, sep_plain, 8, c_subkey);
            int dec_rc = ss_aead_oneshot_decrypt(cfg->cipher, c_subkey, cfg->key_len,
                                                 sep_plain + 4, SS2022_AEAD_NONCE_LEN,
                                                 pkt + 16 + eih_len,
                                                 pkt_len - 16 - eih_len, plain);
            sodium_memzero(c_subkey, sizeof(c_subkey));
            if (dec_rc != 0) {
                sodium_memzero(upsk, sizeof(upsk));
                return;
            }
        }
        pos = 0;
    }

    if (plain_len < pos + 11) {
        if (has_upsk) sodium_memzero(upsk, sizeof(upsk));
        return;
    }
    uint8_t mtype = plain[pos++];
    uint64_t ts = ss_read_u64be(plain + pos); pos += 8;
    uint16_t pad_len = ss_read_u16be(plain + pos); pos += 2;
    if (mtype != 0x00 || !ss2022_validate_timestamp(ts, now_sec)) {
        if (has_upsk) sodium_memzero(upsk, sizeof(upsk));
        return;
    }
    if (pad_len > SS2022_MAX_PADDING || plain_len < pos + pad_len) {
        if (has_upsk) sodium_memzero(upsk, sizeof(upsk));
        return;
    }
    pos += pad_len;

    ss_addr_t target;
    int alen = ss_addr_decode_socks(&target, plain + pos, plain_len - pos);
    if (alen <= 0) {
        if (has_upsk) sodium_memzero(upsk, sizeof(upsk));
        return;
    }
    pos += (size_t)alen;

    if (!sess) {
        sess = udp_create_sess(srv, client_sid, from, flen, upsk);
        if (has_upsk) sodium_memzero(upsk, sizeof(upsk));
        if (!sess) return;
        if (!ss_replay_window_accept(&sess->replay, pkt_id)) return;
    } else {
        if (has_upsk) sodium_memzero(upsk, sizeof(upsk));
        /* Validate replay window BEFORE migrating client_addr so replayed spoofed packets
         * cannot hijack return traffic for an active session. */
        if (!ss_replay_window_accept(&sess->replay, pkt_id)) return;
        sess->client_addr = *from;
        sess->client_addr_len = flen;
    }
    sess->last_active_ms = now_ms;

    const uint8_t *udata = plain + pos;
    size_t udata_len = plain_len - pos;

    struct sockaddr_storage dst_ss;
    socklen_t dst_len = 0;
    if (target.atyp == SS_ATYP_DOMAIN) {
        int fast = ss_dns_resolve_fast(target.u.domain, target.port,
                                       cfg->prefer_ipv4, cfg->ipv4_only, cfg->block_private,
                                       &dst_ss, &dst_len, 1);
        if (fast < 0) return;
        if (fast == 0) {
            if (srv->pending_dns_count >= SS_UDP_MAX_PENDING_DNS) {
                srv->tx_drops++;
                return;
            }
            /* Non-blocking async DNS so UDP domain miss never stalls the event loop */
            udp_pending_dns_t *p = (udp_pending_dns_t *)calloc(1, sizeof(*p));
            if (!p) return;
            p->srv = srv;
            p->sess_idx = (size_t)(sess - srv->sessions);
            p->sess_gen = sess->gen;
            p->payload_len = udata_len;
            if (udata_len > 0) {
                p->payload = (uint8_t *)malloc(udata_len);
                if (!p->payload) { free(p); return; }
                memcpy(p->payload, udata, udata_len);
            }
            p->dns_req = ss_dns_resolve_async(srv->loop, target.u.domain, target.port,
                                              cfg->prefer_ipv4, cfg->ipv4_only, cfg->block_private,
                                              udp_dns_done_cb, p);
            if (!p->dns_req) {
                free(p->payload);
                free(p);
                return;
            }
            p->next = srv->pending_dns;
            if (srv->pending_dns) srv->pending_dns->prev = p;
            srv->pending_dns = p;
            srv->pending_dns_count++;
            return;
        }
    } else {
        if (cfg->ipv4_only && target.atyp == SS_ATYP_IPV6) return;
        if (ss_addr_to_sockaddr(&target, &dst_ss, &dst_len) != 0) return;
        if (cfg->block_private && ss_addr_is_private_or_loopback((const struct sockaddr *)&dst_ss)) return;
    }

    udp_send_outbound(srv, sess, &dst_ss, dst_len, udata, udata_len);
}

static void udp_listen_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    if (!(events & SS_EV_READ)) return;
    ss_udp_server_t *srv = (ss_udp_server_t *)w->arg;
    const ss_srv_config_t *cfg = srv->cfg;
    size_t eih_len = (cfg->user_count > 0) ? 16 : ((cfg->psk_count > 1) ? ((cfg->psk_count - 1) * 16) : 0);

    udp_io_batch_t *io = srv->io_batch;
    uint64_t now_ms = ss_now_ms();
    uint64_t now_sec = ss_epoch_sec();

#ifdef __linux__
    size_t processed = 0;
    while (processed < SS_UDP_TICK_BUDGET) {
        size_t want = SS_UDP_TICK_BUDGET - processed;
        if (want > SS_UDP_BATCH_SIZE) want = SS_UDP_BATCH_SIZE;

        for (size_t i = 0; i < want; i++) {
            io->rx_iovs[i].iov_base = io->rx_bufs[i];
            io->rx_iovs[i].iov_len = SS_UDP_MAX_PKT;
            memset(&io->rx_msgs[i], 0, sizeof(io->rx_msgs[i]));
            io->rx_msgs[i].msg_hdr.msg_iov = &io->rx_iovs[i];
            io->rx_msgs[i].msg_hdr.msg_iovlen = 1;
            io->rx_msgs[i].msg_hdr.msg_name = &io->rx_addrs[i];
            io->rx_msgs[i].msg_hdr.msg_namelen = sizeof(io->rx_addrs[i]);
        }

        int nrecv = recvmmsg(srv->listen_fd, io->rx_msgs, (unsigned int)want, MSG_DONTWAIT, NULL);
        if (nrecv <= 0) {
            if (nrecv < 0 && errno == EINTR) continue;
            break;
        }
        processed += (size_t)nrecv;

        for (int i = 0; i < nrecv; i++) {
            size_t pkt_len = io->rx_msgs[i].msg_len;
            if (pkt_len == 0) continue;
            srv->bytes_rx += (uint64_t)pkt_len;
            udp_process_client_packet(srv, eih_len, io->rx_bufs[i], pkt_len,
                                      &io->rx_addrs[i], io->rx_msgs[i].msg_hdr.msg_namelen,
                                      now_ms, now_sec, io->plain);
        }

        if ((size_t)nrecv < want) break;
    }
#else
    size_t processed = 0;
    while (processed < SS_UDP_TICK_BUDGET) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(srv->listen_fd, io->pkt, sizeof(io->pkt), 0, (struct sockaddr *)&from, &flen);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        processed++;
        srv->bytes_rx += (uint64_t)n;
        udp_process_client_packet(srv, eih_len, io->pkt, (size_t)n, &from, flen, now_ms, now_sec, io->plain);
    }
#endif
}

static void udp_maint_cb(ss_loop_t *loop, ss_timer_t *t) {
    (void)loop;
    ss_udp_server_t *srv = (ss_udp_server_t *)t->arg;
    if (srv->active_sessions == 0) return;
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
    srv->io_batch = udp_batch_acquire(loop);
    if (!srv->io_batch) {
        close(fd);
        free(srv);
        return NULL;
    }
    srv->loop = loop;
    srv->cfg = cfg;
    srv->listen_fd = fd;
    if (cfg->cipher != SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        srv->ipsk_ecb_dec = ss2022_aes_ecb_ctx_new(cfg->psks[0], cfg->key_len, false);
        if (!srv->ipsk_ecb_dec) {
            close(fd);
            udp_batch_release(loop);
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
    while (srv->pending_dns) {
        udp_pending_dns_t *p = srv->pending_dns;
        udp_pending_unlink(p);
        if (p->dns_req) {
            ss_dns_cancel(p->dns_req);
            p->dns_req = NULL;
        }
        free(p->payload);
        free(p);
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
    udp_batch_release(srv->loop);
    free(srv);
}

uint64_t ss_udp_server_active_sessions(const ss_udp_server_t *srv) { return srv ? srv->active_sessions : 0; }
uint64_t ss_udp_server_bytes_tx(const ss_udp_server_t *srv)        { return srv ? srv->bytes_tx : 0; }
uint64_t ss_udp_server_bytes_rx(const ss_udp_server_t *srv)        { return srv ? srv->bytes_rx : 0; }
uint64_t ss_udp_server_tx_drops(const ss_udp_server_t *srv)        { return srv ? srv->tx_drops : 0; }
