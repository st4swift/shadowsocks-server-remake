#ifndef SS2022_SRV_CONFIG_H
#define SS2022_SRV_CONFIG_H

#include "ss2022_srv.h"

typedef enum {
    SS_CIPHER_NONE = 0,
    SS_CIPHER_2022_BLAKE3_AES_128_GCM       = 1,
    SS_CIPHER_2022_BLAKE3_AES_256_GCM       = 2,
    SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305 = 3,
} ss_cipher_type_t;

typedef struct {
    char name[64];
    char password[128];
    uint8_t psk[32];
    uint8_t psk_hash[16]; /* BLAKE3(psk)[0..15] for SIP023 EIH matching */
} ss_user_t;

typedef struct {
    char tag[64];
    char listen[128];
    uint16_t port;
    bool ipv6_only;

    char method[48];
    ss_cipher_type_t cipher;
    size_t key_len;
    size_t salt_len;

    char password[512];
    size_t psk_count;
    uint8_t psks[SS2022_MAX_PSK_CHAIN][32];
    uint8_t psk_hashes[SS2022_MAX_PSK_CHAIN][16]; /* Precomputed BLAKE3(psks[i])[0..15] */

    /* Optional SIP023 multi-user table (server password acts as iPSK) */
    size_t user_count;
    ss_user_t users[SS2022_MAX_USERS];

    bool enable_tcp;
    bool enable_udp;
    bool prefer_ipv4;   /* Prefer IPv4 outbound before IPv6 (avoids VPS IPv6 Google CAPTCHA) */
    bool ipv4_only;     /* Restrict outbound connections to IPv4 only */
    bool block_private; /* Prevent SSRF to loopback / RFC1918 / link-local */
    bool tcp_fast_open;

    uint32_t tcp_timeout_sec;
    uint32_t udp_timeout_sec;
    int udp_buf_size;

    char pid_file[512];
    char log_file[512];
} ss_srv_config_t;

typedef struct {
    size_t count;
    ss_srv_config_t servers[SS2022_MAX_SERVERS];
    int workers; /* 0 = auto (CPU cores on Linux, 1 on macOS) */
    char pid_file[512];
    char log_file[512];
} ss_srv_bundle_t;

ss_cipher_type_t ss_cipher_from_name(const char *name, size_t *key_len, size_t *salt_len);
const char *ss_cipher_to_name(ss_cipher_type_t cipher);

void ss_srv_config_init_defaults(ss_srv_config_t *cfg);
void ss_srv_bundle_init_defaults(ss_srv_bundle_t *bundle);
int  ss_srv_config_validate_keys(ss_srv_config_t *cfg, char *err, size_t err_len);
int  ss_srv_config_load_file(ss_srv_config_t *cfg, const char *path, char *err, size_t err_len);
int  ss_srv_bundle_load_file(ss_srv_bundle_t *bundle, const char *path, char *err, size_t err_len);

#endif /* SS2022_SRV_CONFIG_H */
