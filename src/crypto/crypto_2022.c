#include "crypto/crypto_2022.h"
#include "blake3.h"

#include <limits.h>
#include <openssl/opensslv.h>
#include <pthread.h>
#include <sodium.h>
#include <string.h>

#if defined(OPENSSL_VERSION_MAJOR) && OPENSSL_VERSION_MAJOR >= 3
static EVP_CIPHER *g_evp_aes128_gcm = NULL;
static EVP_CIPHER *g_evp_aes256_gcm = NULL;
static EVP_CIPHER *g_evp_aes128_ecb = NULL;
static EVP_CIPHER *g_evp_aes256_ecb = NULL;
static pthread_once_t g_cipher_fetch_once = PTHREAD_ONCE_INIT;

static void fetch_openssl3_ciphers(void) {
    g_evp_aes128_gcm = EVP_CIPHER_fetch(NULL, "AES-128-GCM", NULL);
    g_evp_aes256_gcm = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
    g_evp_aes128_ecb = EVP_CIPHER_fetch(NULL, "AES-128-ECB", NULL);
    g_evp_aes256_ecb = EVP_CIPHER_fetch(NULL, "AES-256-ECB", NULL);
}

static const EVP_CIPHER *get_aes_gcm_cipher(size_t key_len) {
    pthread_once(&g_cipher_fetch_once, fetch_openssl3_ciphers);
    if (key_len == 16) return g_evp_aes128_gcm ? g_evp_aes128_gcm : EVP_aes_128_gcm();
    if (key_len == 32) return g_evp_aes256_gcm ? g_evp_aes256_gcm : EVP_aes_256_gcm();
    return NULL;
}

static const EVP_CIPHER *get_aes_ecb_cipher(size_t key_len) {
    pthread_once(&g_cipher_fetch_once, fetch_openssl3_ciphers);
    if (key_len == 16) return g_evp_aes128_ecb ? g_evp_aes128_ecb : EVP_aes_128_ecb();
    if (key_len == 32) return g_evp_aes256_ecb ? g_evp_aes256_ecb : EVP_aes_256_ecb();
    return NULL;
}
#else
static const EVP_CIPHER *get_aes_gcm_cipher(size_t key_len) {
    return (key_len == 16) ? EVP_aes_128_gcm() :
           (key_len == 32) ? EVP_aes_256_gcm() : NULL;
}

static const EVP_CIPHER *get_aes_ecb_cipher(size_t key_len) {
    return (key_len == 16) ? EVP_aes_128_ecb() :
           (key_len == 32) ? EVP_aes_256_ecb() : NULL;
}
#endif

int ss_crypto_global_init(void) {
    if (sodium_init() < 0) return -1;
#if defined(OPENSSL_VERSION_MAJOR) && OPENSSL_VERSION_MAJOR >= 3
    pthread_once(&g_cipher_fetch_once, fetch_openssl3_ciphers);
#endif
    return 0;
}

void ss_crypto_random_bytes(void *buf, size_t len) {
    randombytes_buf(buf, len);
}

uint16_t ss_crypto_random_range(uint16_t min_val, uint16_t max_val) {
    if (max_val <= min_val) return min_val;
    uint32_t span = (uint32_t)(max_val - min_val) + 1U;
    return (uint16_t)(min_val + randombytes_uniform(span));
}

/* Increments 96-bit LE nonce; returns true if the counter wrapped back to 0 (exhausted). */
static bool nonce_increment_le12(uint8_t nonce[SS2022_AEAD_NONCE_LEN]) {
    for (size_t i = 0; i < SS2022_AEAD_NONCE_LEN; i++) {
        if (++nonce[i] != 0) return false;
    }
    return true;
}

void ss2022_derive_session_subkey(const uint8_t *psk, size_t key_len,
                                  const uint8_t *salt, size_t salt_len,
                                  uint8_t *out_subkey) {
    uint8_t material[128];
    if (!psk || !salt || !out_subkey || key_len == 0 || key_len > 64 ||
        salt_len > 64 || key_len + salt_len > sizeof(material)) {
        return;
    }
    memcpy(material, psk, key_len);
    memcpy(material + key_len, salt, salt_len);
    blake3_derive_key_oneshot(SS2022_SESSION_CONTEXT, material, key_len + salt_len, out_subkey, key_len);
    sodium_memzero(material, sizeof(material));
}

void ss2022_derive_identity_subkey(const uint8_t *ipsk, size_t key_len,
                                   const uint8_t *salt, size_t salt_len,
                                   uint8_t *out_subkey) {
    uint8_t material[128];
    if (!ipsk || !salt || !out_subkey || key_len == 0 || key_len > 64 ||
        salt_len > 64 || key_len + salt_len > sizeof(material)) {
        return;
    }
    memcpy(material, ipsk, key_len);
    memcpy(material + key_len, salt, salt_len);
    blake3_derive_key_oneshot(SS2022_IDENTITY_CONTEXT, material, key_len + salt_len, out_subkey, key_len);
    sodium_memzero(material, sizeof(material));
}

static _Thread_local EVP_CIPHER_CTX *tls_ecb_enc = NULL;
static _Thread_local EVP_CIPHER_CTX *tls_ecb_dec = NULL;
static _Thread_local EVP_CIPHER_CTX *tls_gcm_enc = NULL;
static _Thread_local EVP_CIPHER_CTX *tls_gcm_dec = NULL;

void ss_crypto_thread_cleanup(void) {
    if (tls_ecb_enc) { EVP_CIPHER_CTX_free(tls_ecb_enc); tls_ecb_enc = NULL; }
    if (tls_ecb_dec) { EVP_CIPHER_CTX_free(tls_ecb_dec); tls_ecb_dec = NULL; }
    if (tls_gcm_enc) { EVP_CIPHER_CTX_free(tls_gcm_enc); tls_gcm_enc = NULL; }
    if (tls_gcm_dec) { EVP_CIPHER_CTX_free(tls_gcm_dec); tls_gcm_dec = NULL; }
}

static EVP_CIPHER_CTX *get_tls_evp_ctx(EVP_CIPHER_CTX **slot) {
    if (!*slot) {
        *slot = EVP_CIPHER_CTX_new();
    } else {
        EVP_CIPHER_CTX_reset(*slot);
    }
    return *slot;
}

int ss2022_aes_ecb_encrypt_block(const uint8_t *key, size_t key_len, const uint8_t in[16], uint8_t out[16]) {
    const EVP_CIPHER *cipher = get_aes_ecb_cipher(key_len);
    if (!cipher) return -1;
    EVP_CIPHER_CTX *ctx = get_tls_evp_ctx(&tls_ecb_enc);
    if (!ctx) return -1;
    int len = 0;
    int ok = EVP_EncryptInit_ex(ctx, cipher, NULL, key, NULL) == 1 &&
             EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
             EVP_EncryptUpdate(ctx, out, &len, in, 16) == 1 &&
             len == 16;
    return ok ? 0 : -1;
}

int ss2022_aes_ecb_decrypt_block(const uint8_t *key, size_t key_len, const uint8_t in[16], uint8_t out[16]) {
    const EVP_CIPHER *cipher = get_aes_ecb_cipher(key_len);
    if (!cipher) return -1;
    EVP_CIPHER_CTX *ctx = get_tls_evp_ctx(&tls_ecb_dec);
    if (!ctx) return -1;
    int len = 0;
    int ok = EVP_DecryptInit_ex(ctx, cipher, NULL, key, NULL) == 1 &&
             EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
             EVP_DecryptUpdate(ctx, out, &len, in, 16) == 1 &&
             len == 16;
    return ok ? 0 : -1;
}

EVP_CIPHER_CTX *ss2022_aes_ecb_ctx_new(const uint8_t *key, size_t key_len, bool is_encrypt) {
    const EVP_CIPHER *cipher = get_aes_ecb_cipher(key_len);
    if (!cipher || !key) return NULL;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return NULL;
    int ok = is_encrypt
                 ? EVP_EncryptInit_ex(ctx, cipher, NULL, key, NULL)
                 : EVP_DecryptInit_ex(ctx, cipher, NULL, key, NULL);
    if (ok != 1 || EVP_CIPHER_CTX_set_padding(ctx, 0) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

int ss2022_aes_ecb_block_ctx(EVP_CIPHER_CTX *ctx, bool is_encrypt, const uint8_t in[16], uint8_t out[16]) {
    if (!ctx) return -1;
    int len = 0;
    int ok = is_encrypt
                 ? EVP_EncryptUpdate(ctx, out, &len, in, 16)
                 : EVP_DecryptUpdate(ctx, out, &len, in, 16);
    return (ok == 1 && len == 16) ? 0 : -1;
}

int ss2022_resolve_tcp_psk(const ss_srv_config_t *cfg,
                           const uint8_t *req_salt,
                           const uint8_t *eih_bytes,
                           size_t eih_len,
                           uint8_t out_upsk[32],
                           const char **out_user_name) {
    if (!cfg || !req_salt || !out_upsk) return -1;
    if (out_user_name) *out_user_name = "default";

    /* Case 1: Multi-user table (server password[0] is iPSK, 16B EIH identifies user) */
    if (cfg->user_count > 0) {
        if (eih_len != 16 || !eih_bytes) return -1;
        uint8_t id_subkey[32], actual_hash[16];
        ss2022_derive_identity_subkey(cfg->psks[0], cfg->key_len, req_salt, cfg->salt_len, id_subkey);
        int rc = ss2022_aes_ecb_decrypt_block(id_subkey, cfg->key_len, eih_bytes, actual_hash);
        sodium_memzero(id_subkey, sizeof(id_subkey));
        if (rc != 0) return -1;
        for (size_t i = 0; i < cfg->user_count; i++) {
            if (sodium_memcmp(cfg->users[i].psk_hash, actual_hash, 16) == 0) {
                memcpy(out_upsk, cfg->users[i].psk, cfg->key_len);
                if (out_user_name) *out_user_name = cfg->users[i].name;
                return 0;
            }
        }
        return -1;
    }

    /* Case 2: Fixed PSK chain (single PSK or iPSK:uPSK in server password) */
    size_t expected_len = (cfg->psk_count > 1) ? ((cfg->psk_count - 1) * 16) : 0;
    if (eih_len != expected_len) return -1;
    for (size_t i = 0; i + 1 < cfg->psk_count; i++) {
        uint8_t id_subkey[32], actual_hash[16];
        ss2022_derive_identity_subkey(cfg->psks[i], cfg->key_len, req_salt, cfg->salt_len, id_subkey);
        int ok = (ss2022_aes_ecb_decrypt_block(id_subkey, cfg->key_len, eih_bytes + i * 16, actual_hash) == 0 &&
                  sodium_memcmp(cfg->psk_hashes[i + 1], actual_hash, 16) == 0);
        sodium_memzero(id_subkey, sizeof(id_subkey));
        if (!ok) return -1;
    }
    memcpy(out_upsk, cfg->psks[cfg->psk_count - 1], cfg->key_len);
    return 0;
}

int ss2022_resolve_udp_psk(const ss_srv_config_t *cfg,
                           const uint8_t sep_hdr_plain[16],
                           const uint8_t *eih_bytes,
                           size_t eih_len,
                           uint8_t out_upsk[32],
                           const char **out_user_name) {
    if (!cfg || !sep_hdr_plain || !out_upsk) return -1;
    if (out_user_name) *out_user_name = "default";

    if (cfg->user_count > 0) {
        if (eih_len != 16 || !eih_bytes) return -1;
        uint8_t plain[16];
        if (ss2022_aes_ecb_decrypt_block(cfg->psks[0], cfg->key_len, eih_bytes, plain) != 0) {
            return -1;
        }
        for (size_t b = 0; b < 16; b++) plain[b] ^= sep_hdr_plain[b];
        for (size_t i = 0; i < cfg->user_count; i++) {
            if (sodium_memcmp(cfg->users[i].psk_hash, plain, 16) == 0) {
                memcpy(out_upsk, cfg->users[i].psk, cfg->key_len);
                if (out_user_name) *out_user_name = cfg->users[i].name;
                return 0;
            }
        }
        return -1;
    }

    size_t expected_len = (cfg->psk_count > 1) ? ((cfg->psk_count - 1) * 16) : 0;
    if (eih_len != expected_len) return -1;
    for (size_t i = 0; i + 1 < cfg->psk_count; i++) {
        uint8_t plain[16];
        if (ss2022_aes_ecb_decrypt_block(cfg->psks[i], cfg->key_len, eih_bytes + i * 16, plain) != 0) {
            return -1;
        }
        for (size_t b = 0; b < 16; b++) plain[b] ^= sep_hdr_plain[b];
        if (sodium_memcmp(cfg->psk_hashes[i + 1], plain, 16) != 0) return -1;
    }
    memcpy(out_upsk, cfg->psks[cfg->psk_count - 1], cfg->key_len);
    return 0;
}

int ss_aead_ctx_init(ss_aead_ctx_t *ctx, ss_cipher_type_t cipher,
                     const uint8_t *subkey, size_t key_len, bool is_encrypt) {
    if (!ctx || !subkey || key_len == 0 || key_len > sizeof(ctx->key)) return -1;
    memset(ctx, 0, sizeof(*ctx));
    ctx->cipher = cipher;
    ctx->key_len = key_len;
    memcpy(ctx->key, subkey, key_len);
    ctx->is_encrypt = is_encrypt;

    if (cipher == SS_CIPHER_2022_BLAKE3_AES_128_GCM ||
        cipher == SS_CIPHER_2022_BLAKE3_AES_256_GCM) {
        const EVP_CIPHER *evp_cipher = get_aes_gcm_cipher(
            (cipher == SS_CIPHER_2022_BLAKE3_AES_128_GCM) ? 16 : 32);
        if (!evp_cipher) return -1;
        ctx->evp = EVP_CIPHER_CTX_new();
        if (!ctx->evp) return -1;
        int ok = is_encrypt
                     ? EVP_EncryptInit_ex(ctx->evp, evp_cipher, NULL, NULL, NULL)
                     : EVP_DecryptInit_ex(ctx->evp, evp_cipher, NULL, NULL, NULL);
        if (ok != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx->evp, EVP_CTRL_GCM_SET_IVLEN, SS2022_AEAD_NONCE_LEN, NULL) != 1) {
            EVP_CIPHER_CTX_free(ctx->evp);
            ctx->evp = NULL;
            return -1;
        }
        ok = is_encrypt
                 ? EVP_EncryptInit_ex(ctx->evp, NULL, NULL, ctx->key, NULL)
                 : EVP_DecryptInit_ex(ctx->evp, NULL, NULL, ctx->key, NULL);
        if (ok != 1) {
            EVP_CIPHER_CTX_free(ctx->evp);
            ctx->evp = NULL;
            return -1;
        }
    } else if (cipher != SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        return -1;
    }
    return 0;
}

void ss_aead_ctx_free(ss_aead_ctx_t *ctx) {
    if (!ctx) return;
    if (ctx->evp) {
        EVP_CIPHER_CTX_free(ctx->evp);
        ctx->evp = NULL;
    }
    sodium_memzero(ctx->key, sizeof(ctx->key));
    sodium_memzero(ctx->nonce, sizeof(ctx->nonce));
}

int ss_aead_encrypt_next(ss_aead_ctx_t *ctx, const uint8_t *plaintext,
                         size_t plain_len, uint8_t *out_cipher_and_tag) {
    if (!ctx || !ctx->is_encrypt || ctx->nonce_exhausted || !out_cipher_and_tag) return -1;
    if (plain_len > (size_t)INT_MAX) return -1;
    if (ctx->cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        unsigned long long clen = 0;
        if (crypto_aead_chacha20poly1305_ietf_encrypt(out_cipher_and_tag, &clen,
                                                      plaintext, plain_len,
                                                      NULL, 0, NULL, ctx->nonce, ctx->key) != 0) {
            return -1;
        }
        if (nonce_increment_le12(ctx->nonce)) ctx->nonce_exhausted = true;
        return 0;
    }

    int outlen = 0, finallen = 0;
    if (EVP_EncryptInit_ex(ctx->evp, NULL, NULL, NULL, ctx->nonce) != 1) return -1;
    if (plain_len > 0 && EVP_EncryptUpdate(ctx->evp, out_cipher_and_tag, &outlen, plaintext, (int)plain_len) != 1) {
        return -1;
    }
    if (EVP_EncryptFinal_ex(ctx->evp, out_cipher_and_tag + outlen, &finallen) != 1) return -1;
    if (EVP_CIPHER_CTX_ctrl(ctx->evp, EVP_CTRL_GCM_GET_TAG, SS2022_AEAD_TAG_LEN,
                            out_cipher_and_tag + plain_len) != 1) {
        return -1;
    }
    if (nonce_increment_le12(ctx->nonce)) ctx->nonce_exhausted = true;
    return 0;
}

int ss_aead_decrypt_next(ss_aead_ctx_t *ctx, const uint8_t *cipher_and_tag,
                         size_t cipher_and_tag_len, uint8_t *out_plaintext) {
    if (!ctx || ctx->is_encrypt || ctx->nonce_exhausted || !cipher_and_tag ||
        cipher_and_tag_len < SS2022_AEAD_TAG_LEN) return -1;
    size_t plain_len = cipher_and_tag_len - SS2022_AEAD_TAG_LEN;
    if (plain_len > (size_t)INT_MAX) return -1;

    if (ctx->cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        unsigned long long mlen = 0;
        if (crypto_aead_chacha20poly1305_ietf_decrypt(out_plaintext, &mlen, NULL,
                                                      cipher_and_tag, cipher_and_tag_len,
                                                      NULL, 0, ctx->nonce, ctx->key) != 0) {
            return -1;
        }
        if (nonce_increment_le12(ctx->nonce)) ctx->nonce_exhausted = true;
        return 0;
    }

    int outlen = 0, finallen = 0;
    if (EVP_DecryptInit_ex(ctx->evp, NULL, NULL, NULL, ctx->nonce) != 1) return -1;
    if (plain_len > 0 && EVP_DecryptUpdate(ctx->evp, out_plaintext, &outlen, cipher_and_tag, (int)plain_len) != 1) {
        return -1;
    }
    uint8_t tag_copy[SS2022_AEAD_TAG_LEN];
    memcpy(tag_copy, cipher_and_tag + plain_len, SS2022_AEAD_TAG_LEN);
    if (EVP_CIPHER_CTX_ctrl(ctx->evp, EVP_CTRL_GCM_SET_TAG, SS2022_AEAD_TAG_LEN, tag_copy) != 1) return -1;
    if (EVP_DecryptFinal_ex(ctx->evp, out_plaintext + outlen, &finallen) != 1) return -1;
    if (nonce_increment_le12(ctx->nonce)) ctx->nonce_exhausted = true;
    return 0;
}

int ss_aead_encrypt_with_nonce(ss_aead_ctx_t *ctx, const uint8_t nonce[SS2022_AEAD_NONCE_LEN],
                               const uint8_t *plaintext, size_t plain_len,
                               uint8_t *out_cipher_and_tag) {
    if (!ctx || !ctx->is_encrypt || !ctx->evp || !nonce || !out_cipher_and_tag) return -1;
    if (plain_len > (size_t)INT_MAX) return -1;
    int outlen = 0, finallen = 0;
    if (EVP_EncryptInit_ex(ctx->evp, NULL, NULL, NULL, nonce) != 1) return -1;
    if (plain_len > 0 && EVP_EncryptUpdate(ctx->evp, out_cipher_and_tag, &outlen, plaintext, (int)plain_len) != 1) {
        return -1;
    }
    if (EVP_EncryptFinal_ex(ctx->evp, out_cipher_and_tag + outlen, &finallen) != 1) return -1;
    if (EVP_CIPHER_CTX_ctrl(ctx->evp, EVP_CTRL_GCM_GET_TAG, SS2022_AEAD_TAG_LEN,
                            out_cipher_and_tag + plain_len) != 1) {
        return -1;
    }
    return 0;
}

int ss_aead_decrypt_with_nonce(ss_aead_ctx_t *ctx, const uint8_t nonce[SS2022_AEAD_NONCE_LEN],
                               const uint8_t *cipher_and_tag, size_t cipher_and_tag_len,
                               uint8_t *out_plaintext) {
    if (!ctx || ctx->is_encrypt || !ctx->evp || !nonce || !cipher_and_tag ||
        cipher_and_tag_len < SS2022_AEAD_TAG_LEN) {
        return -1;
    }
    size_t plain_len = cipher_and_tag_len - SS2022_AEAD_TAG_LEN;
    if (plain_len > (size_t)INT_MAX) return -1;
    int outlen = 0, finallen = 0;
    if (EVP_DecryptInit_ex(ctx->evp, NULL, NULL, NULL, nonce) != 1) return -1;
    if (plain_len > 0 && EVP_DecryptUpdate(ctx->evp, out_plaintext, &outlen, cipher_and_tag, (int)plain_len) != 1) {
        return -1;
    }
    uint8_t tag_copy[SS2022_AEAD_TAG_LEN];
    memcpy(tag_copy, cipher_and_tag + plain_len, SS2022_AEAD_TAG_LEN);
    if (EVP_CIPHER_CTX_ctrl(ctx->evp, EVP_CTRL_GCM_SET_TAG, SS2022_AEAD_TAG_LEN, tag_copy) != 1) return -1;
    if (EVP_DecryptFinal_ex(ctx->evp, out_plaintext + outlen, &finallen) != 1) return -1;
    return 0;
}

int ss_aead_oneshot_encrypt(ss_cipher_type_t cipher, const uint8_t *key, size_t key_len,
                            const uint8_t *nonce, size_t nonce_len,
                            const uint8_t *plaintext, size_t plain_len,
                            uint8_t *out_cipher_and_tag) {
    if (plain_len > (size_t)INT_MAX) return -1;
    if (cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        if (key_len != 32 || nonce_len != SS2022_XCHACHA_NONCE_LEN) return -1;
        unsigned long long clen = 0;
        return crypto_aead_xchacha20poly1305_ietf_encrypt(out_cipher_and_tag, &clen,
                                                         plaintext, plain_len, NULL, 0, NULL, nonce, key);
    }
    if (nonce_len != SS2022_AEAD_NONCE_LEN) return -1;
    const EVP_CIPHER *evp_cipher = get_aes_gcm_cipher(
        (cipher == SS_CIPHER_2022_BLAKE3_AES_128_GCM) ? 16 :
        (cipher == SS_CIPHER_2022_BLAKE3_AES_256_GCM) ? 32 : 0);
    if (!evp_cipher) return -1;
    EVP_CIPHER_CTX *evp = get_tls_evp_ctx(&tls_gcm_enc);
    if (!evp) return -1;
    int outlen = 0, finallen = 0;
    int ok = EVP_EncryptInit_ex(evp, evp_cipher, NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_GCM_SET_IVLEN, SS2022_AEAD_NONCE_LEN, NULL) == 1 &&
             EVP_EncryptInit_ex(evp, NULL, NULL, key, nonce) == 1 &&
             (plain_len == 0 || EVP_EncryptUpdate(evp, out_cipher_and_tag, &outlen, plaintext, (int)plain_len) == 1) &&
             EVP_EncryptFinal_ex(evp, out_cipher_and_tag + outlen, &finallen) == 1 &&
             EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_GCM_GET_TAG, SS2022_AEAD_TAG_LEN, out_cipher_and_tag + plain_len) == 1;
    return ok ? 0 : -1;
}

int ss_aead_oneshot_decrypt(ss_cipher_type_t cipher, const uint8_t *key, size_t key_len,
                            const uint8_t *nonce, size_t nonce_len,
                            const uint8_t *cipher_and_tag, size_t cipher_and_tag_len,
                            uint8_t *out_plaintext) {
    if (cipher_and_tag_len < SS2022_AEAD_TAG_LEN) return -1;
    if (cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        if (key_len != 32 || nonce_len != SS2022_XCHACHA_NONCE_LEN) return -1;
        unsigned long long mlen = 0;
        return crypto_aead_xchacha20poly1305_ietf_decrypt(out_plaintext, &mlen, NULL,
                                                         cipher_and_tag, cipher_and_tag_len,
                                                         NULL, 0, nonce, key);
    }
    if (nonce_len != SS2022_AEAD_NONCE_LEN) return -1;
    const EVP_CIPHER *evp_cipher = get_aes_gcm_cipher(
        (cipher == SS_CIPHER_2022_BLAKE3_AES_128_GCM) ? 16 :
        (cipher == SS_CIPHER_2022_BLAKE3_AES_256_GCM) ? 32 : 0);
    if (!evp_cipher) return -1;
    size_t plain_len = cipher_and_tag_len - SS2022_AEAD_TAG_LEN;
    if (plain_len > (size_t)INT_MAX) return -1;
    uint8_t tag_copy[SS2022_AEAD_TAG_LEN];
    memcpy(tag_copy, cipher_and_tag + plain_len, SS2022_AEAD_TAG_LEN);

    EVP_CIPHER_CTX *evp = get_tls_evp_ctx(&tls_gcm_dec);
    if (!evp) return -1;
    int outlen = 0, finallen = 0;
    int ok = EVP_DecryptInit_ex(evp, evp_cipher, NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_GCM_SET_IVLEN, SS2022_AEAD_NONCE_LEN, NULL) == 1 &&
             EVP_DecryptInit_ex(evp, NULL, NULL, key, nonce) == 1 &&
             (plain_len == 0 || EVP_DecryptUpdate(evp, out_plaintext, &outlen, cipher_and_tag, (int)plain_len) == 1) &&
             EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_GCM_SET_TAG, SS2022_AEAD_TAG_LEN, tag_copy) == 1 &&
             EVP_DecryptFinal_ex(evp, out_plaintext + outlen, &finallen) == 1;
    return ok ? 0 : -1;
}

bool ss2022_validate_timestamp(uint64_t peer_epoch_sec, uint64_t now_epoch_sec) {
    uint64_t diff = (peer_epoch_sec > now_epoch_sec)
                        ? (peer_epoch_sec - now_epoch_sec)
                        : (now_epoch_sec - peer_epoch_sec);
    return diff <= SS2022_TIMESTAMP_TOLERANCE;
}

void ss_replay_window_init(ss_replay_window_t *win) {
    if (win) memset(win, 0, sizeof(*win));
}

bool ss_replay_window_accept(ss_replay_window_t *win, uint64_t packet_id) {
    if (!win) return false;
    const uint64_t word_mask = SS2022_REPLAY_BITMAP_WORDS - 1;
    if (!win->initialized) {
        memset(win->bitmap, 0, sizeof(win->bitmap));
        win->initialized = true;
        win->max_packet_id = packet_id;
        win->bitmap[(packet_id >> 6) & word_mask] = 1ULL << (packet_id & 63);
        return true;
    }
    if (packet_id > win->max_packet_id) {
        uint64_t cur_block = win->max_packet_id >> 6;
        uint64_t new_block = packet_id >> 6;
        uint64_t block_diff = new_block - cur_block;
        if (block_diff >= SS2022_REPLAY_BITMAP_WORDS) {
            memset(win->bitmap, 0, sizeof(win->bitmap));
        } else {
            for (uint64_t b = 1; b <= block_diff; b++) {
                win->bitmap[(cur_block + b) & word_mask] = 0;
            }
        }
        win->max_packet_id = packet_id;
        win->bitmap[new_block & word_mask] |= 1ULL << (packet_id & 63);
        return true;
    }
    uint64_t diff = win->max_packet_id - packet_id;
    if (diff >= SS2022_REPLAY_WINDOW_SIZE) return false;
    uint64_t word_idx = (packet_id >> 6) & word_mask;
    uint64_t mask = 1ULL << (packet_id & 63);
    if (win->bitmap[word_idx] & mask) return false;
    win->bitmap[word_idx] |= mask;
    return true;
}

void ss_salt_filter_init(ss_salt_filter_t *f) {
    if (!f) return;
    memset(f->slots, 0, sizeof(f->slots));
    for (size_t i = 0; i < SS2022_SALT_FILTER_SHARDS; i++) {
        pthread_mutex_init(&f->locks[i], NULL);
    }
}

void ss_salt_filter_destroy(ss_salt_filter_t *f) {
    if (!f) return;
    for (size_t i = 0; i < SS2022_SALT_FILTER_SHARDS; i++) {
        pthread_mutex_destroy(&f->locks[i]);
    }
    sodium_memzero(f->slots, sizeof(f->slots));
}

bool ss_salt_filter_check_and_insert(ss_salt_filter_t *f, const uint8_t *salt, size_t salt_len, uint64_t now_sec) {
    if (!f || !salt || salt_len == 0 || salt_len > 32) return false;
    /* FNV-1a 64-bit hash mapped to (shard, local_slot) so one shard mutex
     * protects the entire probe window across SO_REUSEPORT workers. */
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < salt_len; i++) {
        h ^= salt[i];
        h *= 1099511628211ULL;
    }
    size_t shard = (size_t)((h >> 8) & (SS2022_SALT_FILTER_SHARDS - 1));
    size_t local_mask = SS2022_SALT_FILTER_SHARD_SIZE - 1;
    size_t local_start = (size_t)(h & local_mask);
    size_t base = shard * SS2022_SALT_FILTER_SHARD_SIZE;
    size_t free_idx = SIZE_MAX;

    pthread_mutex_lock(&f->locks[shard]);
    /* Always scan the entire 16-slot probe window so an expired earlier slot
     * cannot hide a live duplicate salt further along the probe chain. */
    for (size_t probe = 0; probe < 16; probe++) {
        size_t idx = base + ((local_start + probe) & local_mask);
        ss_salt_slot_t *slot = &f->slots[idx];
        if (slot->used) {
            if (now_sec > slot->seen_sec + 65ULL) {
                /* Expired (>2x timestamp tolerance): reclaim slot */
                slot->used = false;
                if (free_idx == SIZE_MAX) free_idx = idx;
                continue;
            }
            if (slot->salt_len == salt_len && memcmp(slot->salt, salt, salt_len) == 0) {
                pthread_mutex_unlock(&f->locks[shard]);
                return false; /* Replay detected! */
            }
        } else if (free_idx == SIZE_MAX) {
            free_idx = idx;
        }
    }

    /* Fail-closed when all 16 slots hold live salts: never evict a live salt
     * within its 60s replay window during a salt-flood attack. */
    if (free_idx == SIZE_MAX) {
        pthread_mutex_unlock(&f->locks[shard]);
        return false;
    }

    f->slots[free_idx].used = true;
    f->slots[free_idx].seen_sec = now_sec;
    f->slots[free_idx].salt_len = (uint8_t)salt_len;
    memcpy(f->slots[free_idx].salt, salt, salt_len);
    pthread_mutex_unlock(&f->locks[shard]);
    return true;
}
