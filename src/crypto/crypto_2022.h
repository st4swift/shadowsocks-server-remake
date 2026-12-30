#ifndef SS2022_SRV_CRYPTO_H
#define SS2022_SRV_CRYPTO_H

#include "config/config.h"
#include <openssl/evp.h>
#include <pthread.h>

#define SS2022_AEAD_TAG_LEN       16
#define SS2022_AEAD_NONCE_LEN     12
#define SS2022_XCHACHA_NONCE_LEN  24

#define SS2022_SESSION_CONTEXT    "shadowsocks 2022 session subkey"
#define SS2022_IDENTITY_CONTEXT   "shadowsocks 2022 identity subkey"

typedef struct {
    ss_cipher_type_t cipher;
    uint8_t key[32];
    size_t key_len;
    uint8_t nonce[SS2022_AEAD_NONCE_LEN];
    bool is_encrypt;
    bool nonce_exhausted;
    EVP_CIPHER_CTX *evp;
} ss_aead_ctx_t;

/* 2048-packet sliding window for UDP anti-replay */
#define SS2022_REPLAY_WINDOW_SIZE  2048
#define SS2022_REPLAY_BITMAP_WORDS 64

typedef struct {
    bool initialized;
    uint64_t max_packet_id;
    uint64_t bitmap[SS2022_REPLAY_BITMAP_WORDS];
} ss_replay_window_t;

/* Thread-safe sharded TCP Salt Replay Filter (shared across SO_REUSEPORT workers) */
#define SS2022_SALT_FILTER_SHARDS      64
#define SS2022_SALT_FILTER_SHARD_SIZE  256
#define SS2022_SALT_FILTER_BUCKETS     (SS2022_SALT_FILTER_SHARDS * SS2022_SALT_FILTER_SHARD_SIZE)

typedef struct {
    bool used;
    uint64_t seen_sec;
    uint8_t salt[32];
    uint8_t salt_len;
} ss_salt_slot_t;

typedef struct {
    pthread_mutex_t locks[SS2022_SALT_FILTER_SHARDS];
    ss_salt_slot_t slots[SS2022_SALT_FILTER_BUCKETS];
} ss_salt_filter_t;

int      ss_crypto_global_init(void);
void     ss_crypto_thread_cleanup(void);
void     ss_crypto_random_bytes(void *buf, size_t len);
uint16_t ss_crypto_random_range(uint16_t min_val, uint16_t max_val);

void ss2022_derive_session_subkey(const uint8_t *psk, size_t key_len,
                                  const uint8_t *salt, size_t salt_len,
                                  uint8_t *out_subkey);

void ss2022_derive_identity_subkey(const uint8_t *ipsk, size_t key_len,
                                   const uint8_t *salt, size_t salt_len,
                                   uint8_t *out_subkey);

int  ss2022_aes_ecb_encrypt_block(const uint8_t *key, size_t key_len, const uint8_t in[16], uint8_t out[16]);
int  ss2022_aes_ecb_decrypt_block(const uint8_t *key, size_t key_len, const uint8_t in[16], uint8_t out[16]);

/* Pre-expanded AES-ECB context for zero-overhead per-packet UDP separate header crypto */
EVP_CIPHER_CTX *ss2022_aes_ecb_ctx_new(const uint8_t *key, size_t key_len, bool is_encrypt);
int  ss2022_aes_ecb_block_ctx(EVP_CIPHER_CTX *ctx, bool is_encrypt, const uint8_t in[16], uint8_t out[16]);

/* Resolve final uPSK for incoming TCP/UDP SIP023 EIH (supports both psk_count>1 chain and cfg->users[]) */
int  ss2022_resolve_tcp_psk(const ss_srv_config_t *cfg,
                            const uint8_t *req_salt,
                            const uint8_t *eih_bytes,
                            size_t eih_len,
                            uint8_t out_upsk[32],
                            const char **out_user_name);

int  ss2022_resolve_udp_psk(const ss_srv_config_t *cfg,
                            const uint8_t sep_hdr_plain[16],
                            const uint8_t *eih_bytes,
                            size_t eih_len,
                            uint8_t out_upsk[32],
                            const char **out_user_name);

int  ss_aead_ctx_init(ss_aead_ctx_t *ctx, ss_cipher_type_t cipher,
                      const uint8_t *subkey, size_t key_len, bool is_encrypt);
void ss_aead_ctx_free(ss_aead_ctx_t *ctx);

int  ss_aead_encrypt_next(ss_aead_ctx_t *ctx, const uint8_t *plaintext,
                          size_t plain_len, uint8_t *out_cipher_and_tag);
int  ss_aead_decrypt_next(ss_aead_ctx_t *ctx, const uint8_t *cipher_and_tag,
                          size_t cipher_and_tag_len, uint8_t *out_plaintext);

/* Fast per-packet UDP AEAD reusing pre-expanded key schedule in ss_aead_ctx_t */
int  ss_aead_encrypt_with_nonce(ss_aead_ctx_t *ctx, const uint8_t nonce[SS2022_AEAD_NONCE_LEN],
                                const uint8_t *plaintext, size_t plain_len,
                                uint8_t *out_cipher_and_tag);
int  ss_aead_decrypt_with_nonce(ss_aead_ctx_t *ctx, const uint8_t nonce[SS2022_AEAD_NONCE_LEN],
                                const uint8_t *cipher_and_tag, size_t cipher_and_tag_len,
                                uint8_t *out_plaintext);

int  ss_aead_oneshot_encrypt(ss_cipher_type_t cipher, const uint8_t *key, size_t key_len,
                             const uint8_t *nonce, size_t nonce_len,
                             const uint8_t *plaintext, size_t plain_len,
                             uint8_t *out_cipher_and_tag);

int  ss_aead_oneshot_decrypt(ss_cipher_type_t cipher, const uint8_t *key, size_t key_len,
                             const uint8_t *nonce, size_t nonce_len,
                             const uint8_t *cipher_and_tag, size_t cipher_and_tag_len,
                             uint8_t *out_plaintext);

bool ss2022_validate_timestamp(uint64_t peer_epoch_sec, uint64_t now_epoch_sec);
void ss_replay_window_init(ss_replay_window_t *win);
bool ss_replay_window_accept(ss_replay_window_t *win, uint64_t packet_id);

void ss_salt_filter_init(ss_salt_filter_t *f);
void ss_salt_filter_destroy(ss_salt_filter_t *f);
/* Returns true if salt is fresh (and inserts it); false if duplicate replay detected or shard window saturated */
bool ss_salt_filter_check_and_insert(ss_salt_filter_t *f, const uint8_t *salt, size_t salt_len, uint64_t now_sec);

#endif /* SS2022_SRV_CRYPTO_H */
