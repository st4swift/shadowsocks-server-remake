#include "config/config.h"
#include "crypto/crypto_2022.h"
#include "event/loop.h"
#include "server/dns.h"
#include "server/tcp_relay.h"
#include "server/udp_relay.h"
#include "blake3.h"

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static void test_salt_replay_filter(void) {
    ss_salt_filter_t f;
    ss_salt_filter_init(&f);

    uint8_t s1[32], s2[32];
    memset(s1, 0x11, sizeof(s1));
    memset(s2, 0x22, sizeof(s2));

    assert(ss_salt_filter_check_and_insert(&f, s1, 32, 1000) == true);
    assert(ss_salt_filter_check_and_insert(&f, s1, 32, 1005) == false); /* Replay rejected */
    assert(ss_salt_filter_check_and_insert(&f, s2, 32, 1005) == true);
    assert(ss_salt_filter_check_and_insert(&f, s1, 32, 1070) == true);  /* Expired (>65s), allowed */

    /* Regression: an empty/reclaimed slot before a live entry in the probe chain must not allow replay */
    ss_salt_filter_destroy(&f);
    ss_salt_filter_init(&f);
    uint8_t s3[32];
    memset(s3, 0x33, sizeof(s3));
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < 32; i++) { h ^= s3[i]; h *= 1099511628211ULL; }
    size_t shard = (size_t)((h >> 8) & (SS2022_SALT_FILTER_SHARDS - 1));
    size_t local_mask = SS2022_SALT_FILTER_SHARD_SIZE - 1;
    size_t local_start = (size_t)(h & local_mask);
    size_t base = shard * SS2022_SALT_FILTER_SHARD_SIZE;
    size_t start = base + local_start;
    size_t next_slot = base + ((local_start + 1) & local_mask);
    /* Place a live entry at start+1 while leaving start empty (simulating an expired earlier slot) */
    f.slots[start].used = false;
    f.slots[next_slot].used = true;
    f.slots[next_slot].seen_sec = 1050;
    f.slots[next_slot].salt_len = 32;
    memcpy(f.slots[next_slot].salt, s3, 32);
    assert(ss_salt_filter_check_and_insert(&f, s3, 32, 1060) == false);

    /* Regression: saturated 16-slot live window must fail-closed without evicting live salts */
    for (size_t probe = 0; probe < 16; probe++) {
        size_t idx = base + ((local_start + probe) & local_mask);
        f.slots[idx].used = true;
        f.slots[idx].seen_sec = 1060;
        f.slots[idx].salt_len = 32;
        memset(f.slots[idx].salt, (int)(0x40 + probe), 32);
    }
    assert(ss_salt_filter_check_and_insert(&f, s3, 32, 1065) == false);
    /* Original live salt at start must remain intact (not evicted) */
    uint8_t first_live[32];
    memset(first_live, 0x40, 32);
    assert(memcmp(f.slots[start].salt, first_live, 32) == 0);
    ss_salt_filter_destroy(&f);

    printf("[PASS] TCP Salt Replay Filter (sharded + probe-chain gap + fail-closed saturation)\n");
}

static void test_multi_user_sip023_eih(void) {
    ss_srv_config_t cfg;
    ss_srv_config_init_defaults(&cfg);
    snprintf(cfg.method, sizeof(cfg.method), "2022-blake3-aes-256-gcm");

    uint8_t ipsk[32], u1[32], u2[32];
    ss_crypto_random_bytes(ipsk, 32);
    ss_crypto_random_bytes(u1, 32);
    ss_crypto_random_bytes(u2, 32);
    ss_base64_encode(ipsk, 32, cfg.password, sizeof(cfg.password));

    cfg.user_count = 2;
    snprintf(cfg.users[0].name, sizeof(cfg.users[0].name), "alice");
    ss_base64_encode(u1, 32, cfg.users[0].password, sizeof(cfg.users[0].password));
    snprintf(cfg.users[1].name, sizeof(cfg.users[1].name), "bob");
    ss_base64_encode(u2, 32, cfg.users[1].password, sizeof(cfg.users[1].password));

    char err[128] = {0};
    assert(ss_srv_config_validate_keys(&cfg, err, sizeof(err)) == 0);

    /* Build TCP EIH for bob */
    uint8_t salt[32], id_subkey[32], u2_hash[16], eih[16];
    ss_crypto_random_bytes(salt, 32);
    ss2022_derive_identity_subkey(ipsk, 32, salt, 32, id_subkey);
    blake3_hash_oneshot(u2, 32, u2_hash, 16);
    assert(ss2022_aes_ecb_encrypt_block(id_subkey, 32, u2_hash, eih) == 0);

    uint8_t resolved[32];
    const char *uname = NULL;
    assert(ss2022_resolve_tcp_psk(&cfg, salt, eih, 16, resolved, &uname) == 0);
    assert(strcmp(uname, "bob") == 0);
    assert(memcmp(resolved, u2, 32) == 0);

    /* Tampered EIH must fail */
    eih[0] ^= 0xFF;
    assert(ss2022_resolve_tcp_psk(&cfg, salt, eih, 16, resolved, &uname) != 0);

    /* Build UDP EIH for alice */
    uint8_t sep_plain[16], u1_hash[16], xored[16], ueih[16];
    ss_crypto_random_bytes(sep_plain, 16);
    blake3_hash_oneshot(u1, 32, u1_hash, 16);
    for (int i = 0; i < 16; i++) xored[i] = u1_hash[i] ^ sep_plain[i];
    assert(ss2022_aes_ecb_encrypt_block(ipsk, 32, xored, ueih) == 0);
    assert(ss2022_resolve_udp_psk(&cfg, sep_plain, ueih, 16, resolved, &uname) == 0);
    assert(strcmp(uname, "alice") == 0);
    assert(memcmp(resolved, u1, 32) == 0);

    printf("[PASS] SIP023 Multi-User TCP & UDP Extensible Identity Header resolution\n");
}

static void test_address_and_ssrf_protection(void) {
    ss_addr_t a, out;
    uint8_t buf[64];

    /* IPv4 SOCKS roundtrip */
    assert(ss_addr_set_host_port(&a, "142.250.190.46", 443) == 0);
    int n = ss_addr_encode_socks(&a, buf, sizeof(buf));
    assert(n == 7);
    assert(ss_addr_decode_socks(&out, buf, (size_t)n) == 7);
    assert(out.atyp == SS_ATYP_IPV4 && out.port == 443);

    /* IPv6 SOCKS roundtrip */
    assert(ss_addr_set_host_port(&a, "2607:f8b0:4007:80a::200e", 443) == 0);
    n = ss_addr_encode_socks(&a, buf, sizeof(buf));
    assert(n == 19);
    assert(ss_addr_decode_socks(&out, buf, (size_t)n) == 19);
    assert(out.atyp == SS_ATYP_IPV6 && out.port == 443);

    /* Domain SOCKS roundtrip */
    assert(ss_addr_set_host_port(&a, "generativelanguage.googleapis.com", 443) == 0);
    n = ss_addr_encode_socks(&a, buf, sizeof(buf));
    assert(n == 1 + 1 + (int)strlen("generativelanguage.googleapis.com") + 2);
    assert(ss_addr_decode_socks(&out, buf, (size_t)n) == n);
    assert(out.atyp == SS_ATYP_DOMAIN && strcmp(out.u.domain, "generativelanguage.googleapis.com") == 0);

    /* Malformed SOCKS domain containing embedded NUL must be rejected */
    uint8_t bad_dom[] = { SS_ATYP_DOMAIN, 7, 'a', '.', 'c', '\0', 'o', 'm', 'x', 0x01, 0xBB };
    assert(ss_addr_decode_socks(&out, bad_dom, sizeof(bad_dom)) < 0);

    /* SSRF private/loopback detection (including CGNAT, 0/8, multicast, NAT64 private) */
    struct sockaddr_storage ss;
    socklen_t sslen = 0;
    const char *priv_ips[] = {
        "0.1.2.3", "127.0.0.1", "10.0.0.1", "100.64.0.1", "172.16.5.1",
        "192.0.0.1", "192.168.1.1", "198.18.0.1", "169.254.169.254",
        "224.0.0.1", "255.255.255.255", "::1", "fc00::1", "fe80::1",
        "ff02::1", "::ffff:127.0.0.1", "64:ff9b::10.0.0.1"
    };
    for (size_t i = 0; i < sizeof(priv_ips) / sizeof(priv_ips[0]); i++) {
        assert(ss_addr_set_host_port(&a, priv_ips[i], 80) == 0);
        assert(ss_addr_to_sockaddr(&a, &ss, &sslen) == 0);
        assert(ss_addr_is_private_or_loopback((struct sockaddr *)&ss) == true);
    }
    const char *pub_ips[] = { "8.8.8.8", "142.250.190.46", "2607:f8b0:4007:80a::200e", "64:ff9b::8.8.8.8" };
    for (size_t i = 0; i < sizeof(pub_ips) / sizeof(pub_ips[0]); i++) {
        assert(ss_addr_set_host_port(&a, pub_ips[i], 443) == 0);
        assert(ss_addr_to_sockaddr(&a, &ss, &sslen) == 0);
        assert(ss_addr_is_private_or_loopback((struct sockaddr *)&ss) == false);
    }
    printf("[PASS] SOCKS Address Encoding (IPv4/IPv6/Domain) & SSRF Private-IP Filter\n");
}

static void test_cipher_roundtrips(void) {
    const char *methods[] = {
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305"
    };
    const char *pt = "YouTube 4K + Gemini gRPC + Antigravity SIP022 payload";
    size_t pt_len = strlen(pt);

    for (size_t i = 0; i < 3; i++) {
        size_t klen = 0, slen = 0;
        ss_cipher_type_t c = ss_cipher_from_name(methods[i], &klen, &slen);
        assert(c != SS_CIPHER_NONE);
        uint8_t psk[32], salt[32], subkey[32];
        ss_crypto_random_bytes(psk, klen);
        ss_crypto_random_bytes(salt, slen);
        ss2022_derive_session_subkey(psk, klen, salt, slen, subkey);

        ss_aead_ctx_t enc, dec;
        assert(ss_aead_ctx_init(&enc, c, subkey, klen, true) == 0);
        assert(ss_aead_ctx_init(&dec, c, subkey, klen, false) == 0);

        uint8_t ct[256], out[256];
        for (int chunk = 0; chunk < 4; chunk++) {
            assert(ss_aead_encrypt_next(&enc, (const uint8_t *)pt, pt_len, ct) == 0);
            assert(ss_aead_decrypt_next(&dec, ct, pt_len + 16, out) == 0);
            assert(memcmp(out, pt, pt_len) == 0);
        }

        /* Nonce exhaustion guard: last valid 96-bit nonce succeeds, next call must fail */
        memset(enc.nonce, 0xFF, SS2022_AEAD_NONCE_LEN);
        memset(dec.nonce, 0xFF, SS2022_AEAD_NONCE_LEN);
        assert(ss_aead_encrypt_next(&enc, (const uint8_t *)pt, pt_len, ct) == 0);
        assert(enc.nonce_exhausted == true);
        assert(ss_aead_encrypt_next(&enc, (const uint8_t *)pt, pt_len, ct) != 0);
        assert(ss_aead_decrypt_next(&dec, ct, pt_len + 16, out) == 0);
        assert(dec.nonce_exhausted == true);
        assert(ss_aead_decrypt_next(&dec, ct, pt_len + 16, out) != 0);

        ss_aead_ctx_free(&enc);
        ss_aead_ctx_free(&dec);
    }
    printf("[PASS] SIP022 AEAD Stream Roundtrip & Nonce Exhaustion Guard (AES-128/256-GCM, ChaCha20)\n");
}

/* Minimal echo TCP + UDP backend + server thread for real loopback E2E verification */
typedef struct {
    ss_loop_t *loop;
    ss_srv_config_t cfg;
    ss_tcp_server_t *tcp_srv;
    ss_udp_server_t *udp_srv;
    int echo_tcp_fd;
    ss_io_t echo_tcp_io;
    int echo_udp_fd;
    ss_io_t echo_udp_io;
    uint16_t echo_port;
    _Atomic bool ready;
    _Atomic bool skipped;
    char err_msg[256];
} e2e_ctx_t;

static void echo_tcp_client_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)events;
    uint8_t buf[4096];
    ssize_t n = recv(w->fd, buf, sizeof(buf), 0);
    if (n > 0) {
        ssize_t unused = send(w->fd, buf, (size_t)n, SS_SEND_FLAGS);
        (void)unused;
    } else if (n == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
        int fd = w->fd;
        ss_io_stop(loop, w);
        close(fd);
        free(w);
    }
}

static void echo_tcp_accept_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)events;
    int cfd = accept(w->fd, NULL, NULL);
    if (cfd < 0) return;
    ss_set_nonblocking(cfd);
    ss_io_t *cw = (ss_io_t *)calloc(1, sizeof(*cw));
    ss_io_start(loop, cw, cfd, SS_EV_READ, echo_tcp_client_cb, NULL);
}

static void echo_udp_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop;
    (void)events;
    uint8_t buf[4096];
    struct sockaddr_storage from;
    socklen_t flen = sizeof(from);
    ssize_t n = recvfrom(w->fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &flen);
    if (n > 0) {
        ssize_t unused = sendto(w->fd, buf, (size_t)n, SS_SEND_FLAGS, (struct sockaddr *)&from, flen);
        (void)unused;
    }
}

static void *e2e_server_thread(void *arg) {
    e2e_ctx_t *ctx = (e2e_ctx_t *)arg;
    ctx->loop = ss_loop_create();
    assert(ctx->loop != NULL);

    ctx->tcp_srv = ss_tcp_server_start(ctx->loop, &ctx->cfg, ctx->err_msg, sizeof(ctx->err_msg));
    if (!ctx->tcp_srv) {
        if (strstr(ctx->err_msg, "Operation not permitted") || strstr(ctx->err_msg, "Permission denied")) {
            ctx->skipped = true;
            ctx->ready = true;
            ss_loop_destroy(ctx->loop);
            return NULL;
        }
        fprintf(stderr, "ss_tcp_server_start failed: %s\n", ctx->err_msg);
        assert(ctx->tcp_srv != NULL);
    }
    ctx->udp_srv = ss_udp_server_start(ctx->loop, &ctx->cfg, ctx->err_msg, sizeof(ctx->err_msg));
    assert(ctx->udp_srv != NULL);

    /* Local IPv4 echo TCP & UDP backend */
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
#ifdef __APPLE__
    sin.sin_len = sizeof(sin);
#endif
    sin.sin_family = AF_INET;
    sin.sin_port = htons(ctx->echo_port);
    inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);

    int one = 1;
    ctx->echo_tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(ctx->echo_tcp_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    ss_set_nonblocking(ctx->echo_tcp_fd);
    assert(bind(ctx->echo_tcp_fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    assert(listen(ctx->echo_tcp_fd, 16) == 0);
    ss_io_start(ctx->loop, &ctx->echo_tcp_io, ctx->echo_tcp_fd, SS_EV_READ, echo_tcp_accept_cb, NULL);

    ctx->echo_udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(ctx->echo_udp_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    ss_set_nonblocking(ctx->echo_udp_fd);
    assert(bind(ctx->echo_udp_fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    ss_io_start(ctx->loop, &ctx->echo_udp_io, ctx->echo_udp_fd, SS_EV_READ, echo_udp_cb, NULL);

    ctx->ready = true;
    ss_loop_run(ctx->loop);

    ss_io_stop(ctx->loop, &ctx->echo_tcp_io); close(ctx->echo_tcp_fd);
    ss_io_stop(ctx->loop, &ctx->echo_udp_io); close(ctx->echo_udp_fd);
    ss_tcp_server_stop(ctx->tcp_srv);
    ss_udp_server_stop(ctx->udp_srv);
    ss_loop_destroy(ctx->loop);
    return NULL;
}

static void run_e2e_case(const char *listen_ip, uint16_t srv_port, uint16_t echo_port, const char *method) {
    e2e_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ss_srv_config_init_defaults(&ctx.cfg);
    snprintf(ctx.cfg.listen, sizeof(ctx.cfg.listen), "%s", listen_ip);
    ctx.cfg.port = srv_port;
    snprintf(ctx.cfg.method, sizeof(ctx.cfg.method), "%s", method);
    ctx.cfg.block_private = false; /* Allow 127.0.0.1 echo target in unit test */
    ctx.echo_port = echo_port;

    size_t klen = 0, slen = 0;
    ss_cipher_from_name(method, &klen, &slen);
    uint8_t psk[32];
    ss_crypto_random_bytes(psk, klen);
    ss_base64_encode(psk, klen, ctx.cfg.password, sizeof(ctx.cfg.password));
    assert(ss_srv_config_validate_keys(&ctx.cfg, NULL, 0) == 0);

    pthread_t tid;
    assert(pthread_create(&tid, NULL, e2e_server_thread, &ctx) == 0);
    while (!ctx.ready) usleep(10000);
    if (ctx.skipped) {
        pthread_join(tid, NULL);
        printf("[SKIP] E2E loopback test on %s:%u (%s) — sandbox blocked bind(): %s\n",
               listen_ip, srv_port, method, ctx.err_msg);
        return;
    }

    /* 1) E2E TCP test + Salt replay rejection test */
    ss_addr_t srv_addr;
    assert(ss_addr_set_host_port(&srv_addr, (strcmp(listen_ip, "::") == 0) ? "127.0.0.1" : listen_ip, srv_port) == 0);
    struct sockaddr_storage srv_ss;
    socklen_t srv_ss_len = 0;
    assert(ss_addr_to_sockaddr(&srv_addr, &srv_ss, &srv_ss_len) == 0);

    /* Build SIP022 TCP client handshake targeting 127.0.0.1:echo_port with initial payload */
    const char *msg = "HELLO-SS2022-DEBIAN13-TCP";
    size_t msg_len = strlen(msg);
    uint8_t req_salt[32], tx_subkey[32];
    ss_crypto_random_bytes(req_salt, slen);
    ss2022_derive_session_subkey(psk, klen, req_salt, slen, tx_subkey);

    ss_aead_ctx_t tx_aead;
    assert(ss_aead_ctx_init(&tx_aead, ctx.cfg.cipher, tx_subkey, klen, true) == 0);

    ss_addr_t tgt;
    assert(ss_addr_set_host_port(&tgt, "127.0.0.1", echo_port) == 0);
    uint8_t addr_enc[32];
    int alen = ss_addr_encode_socks(&tgt, addr_enc, sizeof(addr_enc));
    uint16_t pad_len = 8;
    uint16_t var_len = (uint16_t)(alen + 2 + pad_len + msg_len);

    uint8_t fixed[11];
    fixed[0] = 0x00;
    ss_write_u64be(fixed + 1, ss_epoch_sec());
    ss_write_u16be(fixed + 9, var_len);

    uint8_t var_plain[256];
    memcpy(var_plain, addr_enc, (size_t)alen);
    ss_write_u16be(var_plain + alen, pad_len);
    ss_crypto_random_bytes(var_plain + alen + 2, pad_len);
    memcpy(var_plain + alen + 2 + pad_len, msg, msg_len);

    uint8_t wire[512];
    size_t wpos = 0;
    memcpy(wire + wpos, req_salt, slen); wpos += slen;
    assert(ss_aead_encrypt_next(&tx_aead, fixed, 11, wire + wpos) == 0); wpos += 11 + 16;
    assert(ss_aead_encrypt_next(&tx_aead, var_plain, var_len, wire + wpos) == 0); wpos += var_len + 16;
    ss_aead_ctx_free(&tx_aead);

    int cfd = socket(srv_ss.ss_family, SOCK_STREAM, 0);
    assert(cfd >= 0);
    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    assert(connect(cfd, (struct sockaddr *)&srv_ss, srv_ss_len) == 0);
    assert(send(cfd, wire, wpos, SS_SEND_FLAGS) == (ssize_t)wpos);

    /* Read & decrypt SIP022 server response header + first payload */
    uint8_t rbuf[512];
    size_t rtot = 0;
    size_t expect_min = slen + (1 + 8 + slen + 2 + 16) + (msg_len + 16);
    while (rtot < expect_min) {
        ssize_t n = recv(cfd, rbuf + rtot, sizeof(rbuf) - rtot, 0);
        assert(n > 0);
        rtot += (size_t)n;
    }
    close(cfd);

    uint8_t rx_subkey[32];
    ss2022_derive_session_subkey(psk, klen, rbuf, slen, rx_subkey);
    ss_aead_ctx_t rx_aead;
    assert(ss_aead_ctx_init(&rx_aead, ctx.cfg.cipher, rx_subkey, klen, false) == 0);
    uint8_t rhdr[64];
    size_t rhdr_len = 1 + 8 + slen + 2;
    assert(ss_aead_decrypt_next(&rx_aead, rbuf + slen, rhdr_len + 16, rhdr) == 0);
    assert(rhdr[0] == 0x01);
    assert(memcmp(rhdr + 9, req_salt, slen) == 0);
    uint16_t first_len = ss_read_u16be(rhdr + 9 + slen);
    assert(first_len == msg_len);
    uint8_t echoed[64] = {0};
    assert(ss_aead_decrypt_next(&rx_aead, rbuf + slen + rhdr_len + 16, first_len + 16, echoed) == 0);
    assert(memcmp(echoed, msg, msg_len) == 0);
    ss_aead_ctx_free(&rx_aead);

    /* Replay exact same TCP handshake -> server must close without replying */
    int rfd = socket(srv_ss.ss_family, SOCK_STREAM, 0);
    assert(rfd >= 0);
    setsockopt(rfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    assert(connect(rfd, (struct sockaddr *)&srv_ss, srv_ss_len) == 0);
    assert(send(rfd, wire, wpos, SS_SEND_FLAGS) == (ssize_t)wpos);
    ssize_t rn = recv(rfd, rbuf, sizeof(rbuf), 0);
    assert(rn == 0); /* Immediately closed by Salt Replay Filter */
    close(rfd);

    /* 2) E2E UDP test */
    const char *umsg = "HELLO-SS2022-DEBIAN13-UDP";
    size_t ulen = strlen(umsg);
    uint64_t csid = 0x1122334455667788ULL;
    uint8_t ubody[256], upkt[512];
    size_t ub = 0, upkt_len = 0;

    if (ctx.cfg.cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        ss_write_u64be(ubody + ub, csid); ub += 8;
        ss_write_u64be(ubody + ub, 0);    ub += 8;
        ubody[ub++] = 0x00;
        ss_write_u64be(ubody + ub, ss_epoch_sec()); ub += 8;
        ss_write_u16be(ubody + ub, 0); ub += 2;
        memcpy(ubody + ub, addr_enc, (size_t)alen); ub += (size_t)alen;
        memcpy(ubody + ub, umsg, ulen); ub += ulen;
        ss_crypto_random_bytes(upkt, 24);
        assert(ss_aead_oneshot_encrypt(ctx.cfg.cipher, psk, 32, upkt, 24, ubody, ub, upkt + 24) == 0);
        upkt_len = 24 + ub + 16;
    } else {
        uint8_t sep[16], usub[32];
        ss_write_u64be(sep, csid);
        ss_write_u64be(sep + 8, 0);
        assert(ss2022_aes_ecb_encrypt_block(psk, klen, sep, upkt) == 0);
        ss2022_derive_session_subkey(psk, klen, sep, 8, usub);
        ubody[ub++] = 0x00;
        ss_write_u64be(ubody + ub, ss_epoch_sec()); ub += 8;
        ss_write_u16be(ubody + ub, 0); ub += 2;
        memcpy(ubody + ub, addr_enc, (size_t)alen); ub += (size_t)alen;
        memcpy(ubody + ub, umsg, ulen); ub += ulen;
        assert(ss_aead_oneshot_encrypt(ctx.cfg.cipher, usub, klen, sep + 4, 12, ubody, ub, upkt + 16) == 0);
        upkt_len = 16 + ub + 16;
    }

    int ufd = socket(srv_ss.ss_family, SOCK_DGRAM, 0);
    assert(ufd >= 0);
    setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    assert(sendto(ufd, upkt, upkt_len, SS_SEND_FLAGS, (struct sockaddr *)&srv_ss, srv_ss_len) == (ssize_t)upkt_len);
    ssize_t un = recvfrom(ufd, rbuf, sizeof(rbuf), 0, NULL, NULL);
    assert(un > 32);

    /* Regression: replaying pkt_id=0 from a different source socket must NOT hijack client_addr */
    int spoof_fd = socket(srv_ss.ss_family, SOCK_DGRAM, 0);
    assert(spoof_fd >= 0);
    struct timeval short_tv = { .tv_sec = 0, .tv_usec = 150000 };
    setsockopt(spoof_fd, SOL_SOCKET, SO_RCVTIMEO, &short_tv, sizeof(short_tv));
    assert(sendto(spoof_fd, upkt, upkt_len, SS_SEND_FLAGS, (struct sockaddr *)&srv_ss, srv_ss_len) == (ssize_t)upkt_len);
    assert(recvfrom(spoof_fd, rbuf, sizeof(rbuf), 0, NULL, NULL) < 0);
    close(spoof_fd);
    close(ufd);

    uint8_t uplain[512];
    size_t upos = 0, upl = 0;
    if (ctx.cfg.cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        upl = (size_t)un - 24 - 16;
        assert(ss_aead_oneshot_decrypt(ctx.cfg.cipher, psk, 32, rbuf, 24, rbuf + 24, (size_t)un - 24, uplain) == 0);
        upos = 16;
    } else {
        uint8_t sep_p[16], ssub[32];
        assert(ss2022_aes_ecb_decrypt_block(psk, klen, rbuf, sep_p) == 0);
        ss2022_derive_session_subkey(psk, klen, sep_p, 8, ssub);
        upl = (size_t)un - 16 - 16;
        assert(ss_aead_oneshot_decrypt(ctx.cfg.cipher, ssub, klen, sep_p + 4, 12, rbuf + 16, (size_t)un - 16, uplain) == 0);
        upos = 0;
    }
    assert(uplain[upos++] == 0x01);
    upos += 8; /* ts */
    assert(ss_read_u64be(uplain + upos) == csid); upos += 8;
    uint16_t rpad = ss_read_u16be(uplain + upos); upos += 2 + rpad;
    ss_addr_t rsrc;
    int ralen = ss_addr_decode_socks(&rsrc, uplain + upos, upl - upos);
    assert(ralen > 0);
    upos += (size_t)ralen;
    assert(upl - upos == ulen);
    assert(memcmp(uplain + upos, umsg, ulen) == 0);

    ss_loop_stop(ctx.loop);
    pthread_join(tid, NULL);
    printf("[PASS] E2E TCP + UDP + Salt Replay Rejection on %s:%u (%s)\n", listen_ip, srv_port, method);
}

static void test_multiport_bundle_config(void) {
    uint8_t k1[32], k2[32], k3[16];
    char b1[64], b2[64], b3[64];
    ss_crypto_random_bytes(k1, 32);
    ss_crypto_random_bytes(k2, 32);
    ss_crypto_random_bytes(k3, 16);
    ss_base64_encode(k1, 32, b1, sizeof(b1));
    ss_base64_encode(k2, 32, b2, sizeof(b2));
    ss_base64_encode(k3, 16, b3, sizeof(b3));

    const char *path = "/tmp/test_ss2022_multiport.json";
    FILE *fp = fopen(path, "w");
    assert(fp != NULL);
    fprintf(fp,
            "{\n"
            "  \"listen\": \"::\",\n"
            "  \"method\": \"2022-blake3-aes-256-gcm\",\n"
            "  \"prefer_ipv4\": true,\n"
            "  \"servers\": [\n"
            "    {\"tag\": \"p1\", \"port\": 8388, \"password\": \"%s\"},\n"
            "    {\"tag\": \"p2\", \"port\": 8443, \"method\": \"2022-blake3-chacha20-poly1305\", \"password\": \"%s\"},\n"
            "    {\"tag\": \"p3\", \"port\": 9000, \"method\": \"2022-blake3-aes-128-gcm\", \"password\": \"%s\"}\n"
            "  ]\n"
            "}\n", b1, b2, b3);
    fclose(fp);

    ss_srv_bundle_t bundle;
    ss_srv_bundle_init_defaults(&bundle);
    char err[256] = {0};
    assert(ss_srv_bundle_load_file(&bundle, path, err, sizeof(err)) == 0);
    assert(bundle.count == 3);
    assert(bundle.servers[0].port == 8388 && strcmp(bundle.servers[0].tag, "p1") == 0);
    assert(bundle.servers[1].port == 8443 && bundle.servers[1].cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305);
    assert(bundle.servers[2].port == 9000 && bundle.servers[2].cipher == SS_CIPHER_2022_BLAKE3_AES_128_GCM);
    unlink(path);

    /* Duplicate port must be rejected */
    const char *dup_path = "/tmp/test_ss2022_dup.json";
    fp = fopen(dup_path, "w");
    assert(fp != NULL);
    fprintf(fp,
            "{\"servers\":[{\"port\":8388,\"password\":\"%s\"},{\"port\":8388,\"password\":\"%s\"}]}\n",
            b1, b2);
    fclose(fp);
    assert(ss_srv_bundle_load_file(&bundle, dup_path, err, sizeof(err)) != 0);
    assert(strstr(err, "duplicate") != NULL);
    unlink(dup_path);

    /* Out-of-range port (e.g. 70000) must be rejected instead of silently truncated */
    const char *bad_port_path = "/tmp/test_ss2022_badport.json";
    fp = fopen(bad_port_path, "w");
    assert(fp != NULL);
    fprintf(fp, "{\"port\":70000,\"password\":\"%s\"}\n", b1);
    fclose(fp);
    assert(ss_srv_bundle_load_file(&bundle, bad_port_path, err, sizeof(err)) != 0);
    unlink(bad_port_path);

    printf("[PASS] Multi-Port servers[] Config Inheritance, Per-Port Cipher & Port Validation\n");
}

static int g_nospin_io_calls = 0;
static void nospin_io_cb(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    (void)loop; (void)w; (void)events;
    g_nospin_io_calls++;
}
static void nospin_stop_cb(ss_loop_t *loop, ss_timer_t *t) {
    (void)t;
    ss_loop_stop(loop);
}

static void test_epoll_hup_no_busy_spin(void) {
    int sp[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    ss_set_nonblocking(sp[0]);
    close(sp[1]); /* Immediately put sp[0] into permanent EPOLLHUP state */

    ss_loop_t *loop = ss_loop_create();
    assert(loop != NULL);
    g_nospin_io_calls = 0;
    ss_io_t w;
    assert(ss_io_start(loop, &w, sp[0], SS_EV_READ, nospin_io_cb, NULL) == 0);
    /* Pausing watcher with SS_EV_NONE must remove from epoll so EPOLLHUP never spins */
    assert(ss_io_mod(loop, &w, SS_EV_NONE) == 0);

    ss_timer_t stop_t;
    assert(ss_timer_start(loop, &stop_t, 80, false, nospin_stop_cb, NULL) == 0);
    assert(ss_loop_run(loop) == 0);
    assert(g_nospin_io_calls == 0);

    ss_io_stop(loop, &w);
    close(sp[0]);
    ss_loop_destroy(loop);
    printf("[PASS] Event Loop EPOLLHUP/SS_EV_NONE Zero Busy-Spin Regression\n");
}

static volatile int g_dns_test_done = 0;
static volatile size_t g_dns_test_count = 0;
static void dns_async_test_cb(const struct sockaddr_storage *addrs, const socklen_t *lens, size_t count, void *arg) {
    (void)addrs; (void)lens;
    ss_loop_t *loop = (ss_loop_t *)arg;
    g_dns_test_count = count;
    g_dns_test_done = 1;
    ss_loop_stop(loop);
}

static void test_dns_async_worker_pool(void) {
    ss_loop_t *loop = ss_loop_create();
    assert(loop != NULL);
    g_dns_test_done = 0;
    g_dns_test_count = 0;
    /* Exercises DNS worker pool creation + localhost resolution through async pipe */
    ss_dns_req_t *req = ss_dns_resolve_async(loop, "localhost", 443, true, false, false, dns_async_test_cb, loop);
    assert(req != NULL);
    ss_timer_t guard;
    assert(ss_timer_start(loop, &guard, 3000, false, nospin_stop_cb, NULL) == 0);
    assert(ss_loop_run(loop) == 0);
    assert(g_dns_test_done == 1);
    assert(g_dns_test_count >= 1);
    ss_timer_stop(loop, &guard);
    ss_loop_destroy(loop);
    printf("[PASS] Async DNS Worker Pool Resolution (localhost)\n");
}

static void *loop_stop_waker_thread(void *arg) {
    ss_loop_t *loop = (ss_loop_t *)arg;
    usleep(30000);
    ss_loop_stop(loop);
    return NULL;
}

static void test_dns_cache_isolation_and_loop_wakeup(void) {
    struct sockaddr_storage addrs[SS_DNS_MAX_CANDIDATES];
    socklen_t lens[SS_DNS_MAX_CANDIDATES];

    /* Resolving localhost with block_private=true must be blocked without poisoning the cache */
    int blocked = ss_dns_resolve_sync("localhost", 443, true, false, true, addrs, lens, SS_DNS_MAX_CANDIDATES);
    assert(blocked <= 0);
    int allowed = ss_dns_resolve_fast("localhost", 443, true, false, false, addrs, lens, SS_DNS_MAX_CANDIDATES);
    if (allowed == 0) {
        allowed = ss_dns_resolve_sync("localhost", 443, true, false, false, addrs, lens, SS_DNS_MAX_CANDIDATES);
    }
    assert(allowed >= 1);

    /* Cross-thread ss_loop_stop() must wake an idle loop with no timers via eventfd */
    ss_loop_t *loop = ss_loop_create();
    assert(loop != NULL);
    pthread_t waker;
    assert(pthread_create(&waker, NULL, loop_stop_waker_thread, loop) == 0);
    uint64_t t0 = ss_now_ms();
    assert(ss_loop_run(loop) == 0);
    uint64_t elapsed = ss_now_ms() - t0;
    pthread_join(waker, NULL);
    ss_loop_destroy(loop);
    assert(elapsed < 400);

    /* Thread-local OpenSSL EVP_CIPHER_CTX cleanup must be idempotent and safe to reuse */
    ss_crypto_thread_cleanup();
    ss_crypto_thread_cleanup();

    printf("[PASS] DNS Cache block_private Isolation, Instant eventfd Wakeup (%llums) & TLS Crypto Cleanup\n",
           (unsigned long long)elapsed);
}

static int g_heap_order[8];
static size_t g_heap_order_n = 0;

static void heap_order_cb(ss_loop_t *loop, ss_timer_t *t) {
    int id = (int)(intptr_t)t->arg;
    if (g_heap_order_n < 8) {
        g_heap_order[g_heap_order_n++] = id;
    }
    if (id == 5) {
        ss_loop_stop(loop);
    }
}

static void test_timer_min_heap_ordering(void) {
    ss_loop_t *loop = ss_loop_create();
    assert(loop != NULL);
    g_heap_order_n = 0;

    ss_timer_t t1, t2, t3, t4, t5, t_cancel;
    assert(ss_timer_start(loop, &t5, 100, false, heap_order_cb, (void *)(intptr_t)5) == 0);
    assert(ss_timer_start(loop, &t2, 30,  false, heap_order_cb, (void *)(intptr_t)2) == 0);
    assert(ss_timer_start(loop, &t4, 75,  false, heap_order_cb, (void *)(intptr_t)4) == 0);
    assert(ss_timer_start(loop, &t_cancel, 50, false, heap_order_cb, (void *)(intptr_t)99) == 0);
    assert(ss_timer_start(loop, &t1, 10,  false, heap_order_cb, (void *)(intptr_t)1) == 0);
    assert(ss_timer_start(loop, &t3, 55,  false, heap_order_cb, (void *)(intptr_t)3) == 0);
    ss_timer_stop(loop, &t_cancel);

    assert(ss_loop_run(loop) == 0);
    assert(g_heap_order_n == 5);
    assert(g_heap_order[0] == 1 && g_heap_order[1] == 2 &&
           g_heap_order[2] == 3 && g_heap_order[3] == 4 && g_heap_order[4] == 5);
    ss_loop_destroy(loop);
    printf("[PASS] Event Loop Min-Heap Timer Ordering & Mid-Heap Cancellation\n");
}

int main(void) {
    assert(ss_crypto_global_init() == 0);
    ss_log_init(SS_LOG_WARN, NULL);

    test_salt_replay_filter();
    test_multi_user_sip023_eih();
    test_address_and_ssrf_protection();
    test_cipher_roundtrips();
    test_multiport_bundle_config();
    test_epoll_hup_no_busy_spin();
    test_dns_async_worker_pool();
    test_dns_cache_isolation_and_loop_wakeup();
    test_timer_min_heap_ordering();
    run_e2e_case("::", 28388, 28389, "2022-blake3-aes-256-gcm");
    run_e2e_case("::1", 28390, 28391, "2022-blake3-aes-128-gcm");
    run_e2e_case("127.0.0.1", 28392, 28393, "2022-blake3-chacha20-poly1305");

    ss_crypto_thread_cleanup();
    printf("\nAll ss2022-server tests passed successfully!\n");
    return 0;
}
