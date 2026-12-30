#include "config/config.h"
#include "blake3.h"

#include <json-c/json.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

ss_cipher_type_t ss_cipher_from_name(const char *name, size_t *key_len, size_t *salt_len) {
    if (!name) return SS_CIPHER_NONE;
    if (strcasecmp(name, "2022-blake3-aes-128-gcm") == 0) {
        if (key_len) *key_len = 16;
        if (salt_len) *salt_len = 16;
        return SS_CIPHER_2022_BLAKE3_AES_128_GCM;
    }
    if (strcasecmp(name, "2022-blake3-aes-256-gcm") == 0) {
        if (key_len) *key_len = 32;
        if (salt_len) *salt_len = 32;
        return SS_CIPHER_2022_BLAKE3_AES_256_GCM;
    }
    if (strcasecmp(name, "2022-blake3-chacha20-poly1305") == 0) {
        if (key_len) *key_len = 32;
        if (salt_len) *salt_len = 32;
        return SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305;
    }
    return SS_CIPHER_NONE;
}

const char *ss_cipher_to_name(ss_cipher_type_t cipher) {
    switch (cipher) {
        case SS_CIPHER_2022_BLAKE3_AES_128_GCM:       return "2022-blake3-aes-128-gcm";
        case SS_CIPHER_2022_BLAKE3_AES_256_GCM:       return "2022-blake3-aes-256-gcm";
        case SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305: return "2022-blake3-chacha20-poly1305";
        default:                                      return "unknown";
    }
}

void ss_srv_config_init_defaults(ss_srv_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->listen, sizeof(cfg->listen), "::");
    cfg->port = 8388;
    cfg->ipv6_only = false;
    snprintf(cfg->method, sizeof(cfg->method), "2022-blake3-aes-256-gcm");
    cfg->enable_tcp = true;
    cfg->enable_udp = true;
    cfg->prefer_ipv4 = true;
    cfg->ipv4_only = false;
    cfg->block_private = true;
    cfg->tcp_fast_open = true;
    cfg->tcp_timeout_sec = 300;
    cfg->udp_timeout_sec = 300;
    cfg->udp_buf_size = 4 * 1024 * 1024;
    snprintf(cfg->pid_file, sizeof(cfg->pid_file), "/tmp/ss2022-server.pid");
}

int ss_srv_config_validate_keys(ss_srv_config_t *cfg, char *err, size_t err_len) {
    if (!cfg) return -1;
    cfg->cipher = ss_cipher_from_name(cfg->method, &cfg->key_len, &cfg->salt_len);
    if (cfg->cipher == SS_CIPHER_NONE) {
        if (err) snprintf(err, err_len, "unsupported cipher '%s'", cfg->method);
        return -1;
    }
    if (cfg->port == 0) {
        if (err) snprintf(err, err_len, "port must be 1..65535");
        return -1;
    }
    if (cfg->password[0] == '\0') {
        if (err) snprintf(err, err_len, "missing server password (Base64 PSK)");
        return -1;
    }

    /* Parse colon-separated PSK chain (single PSK or SIP023 iPSK:uPSK) */
    cfg->psk_count = 0;
    const char *p = cfg->password;
    while (*p != '\0') {
        if (cfg->psk_count >= SS2022_MAX_PSK_CHAIN) {
            if (err) snprintf(err, err_len, "too many colon-separated PSKs (max %d)", SS2022_MAX_PSK_CHAIN);
            return -1;
        }
        const char *colon = strchr(p, ':');
        size_t seg_len = colon ? (size_t)(colon - p) : strlen(p);
        uint8_t raw[64];
        int dec = ss_base64_decode(p, seg_len, raw, sizeof(raw));
        if (dec != (int)cfg->key_len) {
            sodium_memzero(raw, sizeof(raw));
            if (err) snprintf(err, err_len, "PSK[%zu] decoded to %d bytes, expected %zu bytes for %s",
                              cfg->psk_count, dec, cfg->key_len, cfg->method);
            return -1;
        }
        memcpy(cfg->psks[cfg->psk_count], raw, cfg->key_len);
        blake3_hash_oneshot(cfg->psks[cfg->psk_count], cfg->key_len, cfg->psk_hashes[cfg->psk_count], 16);
        sodium_memzero(raw, sizeof(raw));
        cfg->psk_count++;
        if (!colon) break;
        p = colon + 1;
    }
    if (cfg->psk_count == 0) {
        if (err) snprintf(err, err_len, "empty password");
        return -1;
    }

    /* Validate optional multi-user SIP023 table */
    if (cfg->user_count > 0) {
        if (cfg->cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
            if (err) snprintf(err, err_len, "SIP023 multi-user EIH is only supported with AES-GCM ciphers");
            return -1;
        }
        for (size_t i = 0; i < cfg->user_count; i++) {
            uint8_t raw[64];
            int dec = ss_base64_decode(cfg->users[i].password, strlen(cfg->users[i].password), raw, sizeof(raw));
            if (dec != (int)cfg->key_len) {
                sodium_memzero(raw, sizeof(raw));
                if (err) snprintf(err, err_len, "user '%s' PSK decoded to %d bytes, expected %zu",
                                  cfg->users[i].name, dec, cfg->key_len);
                return -1;
            }
            memcpy(cfg->users[i].psk, raw, cfg->key_len);
            sodium_memzero(raw, sizeof(raw));
            blake3_hash_oneshot(cfg->users[i].psk, cfg->key_len, cfg->users[i].psk_hash, 16);
        }
    }
    return 0;
}

void ss_srv_bundle_init_defaults(ss_srv_bundle_t *bundle) {
    memset(bundle, 0, sizeof(*bundle));
    ss_srv_config_init_defaults(&bundle->servers[0]);
    bundle->count = 1;
    snprintf(bundle->pid_file, sizeof(bundle->pid_file), "/tmp/ss2022-server.pid");
}

static void parse_server_json_obj(ss_srv_config_t *cfg, struct json_object *obj) {
    struct json_object *v = NULL;
    if (json_object_object_get_ex(obj, "tag", &v) || json_object_object_get_ex(obj, "name", &v)) {
        const char *s = json_object_get_string(v);
        if (s && s[0]) snprintf(cfg->tag, sizeof(cfg->tag), "%s", s);
    }
    if (json_object_object_get_ex(obj, "listen", &v) || json_object_object_get_ex(obj, "server", &v)) {
        const char *s = json_object_get_string(v);
        if (s && s[0]) snprintf(cfg->listen, sizeof(cfg->listen), "%s", s);
    }
    if (json_object_object_get_ex(obj, "port", &v) || json_object_object_get_ex(obj, "server_port", &v)) {
        int port_val = json_object_get_int(v);
        cfg->port = (port_val >= 1 && port_val <= 65535) ? (uint16_t)port_val : 0;
    }
    if (json_object_object_get_ex(obj, "ipv6_only", &v)) {
        cfg->ipv6_only = json_object_get_boolean(v);
    }
    if (json_object_object_get_ex(obj, "method", &v)) {
        const char *s = json_object_get_string(v);
        if (s && s[0]) snprintf(cfg->method, sizeof(cfg->method), "%s", s);
    }
    if (json_object_object_get_ex(obj, "password", &v)) {
        const char *s = json_object_get_string(v);
        if (s && s[0]) snprintf(cfg->password, sizeof(cfg->password), "%s", s);
    }
    if (json_object_object_get_ex(obj, "enable_tcp", &v)) {
        cfg->enable_tcp = json_object_get_boolean(v);
    }
    if (json_object_object_get_ex(obj, "enable_udp", &v)) {
        cfg->enable_udp = json_object_get_boolean(v);
    }
    if (json_object_object_get_ex(obj, "prefer_ipv4", &v)) {
        cfg->prefer_ipv4 = json_object_get_boolean(v);
    }
    if (json_object_object_get_ex(obj, "ipv4_only", &v)) {
        cfg->ipv4_only = json_object_get_boolean(v);
    }
    if (json_object_object_get_ex(obj, "block_private", &v)) {
        cfg->block_private = json_object_get_boolean(v);
    }
    if (json_object_object_get_ex(obj, "tcp_fast_open", &v)) {
        cfg->tcp_fast_open = json_object_get_boolean(v);
    }
    if (json_object_object_get_ex(obj, "tcp_timeout", &v)) {
        int t = json_object_get_int(v);
        if (t >= 10) cfg->tcp_timeout_sec = (uint32_t)t;
    }
    if (json_object_object_get_ex(obj, "udp_timeout", &v)) {
        int t = json_object_get_int(v);
        if (t >= 10) cfg->udp_timeout_sec = (uint32_t)t;
    }
    if (json_object_object_get_ex(obj, "udp_buf_size", &v)) {
        int b = json_object_get_int(v);
        if (b >= 65536) cfg->udp_buf_size = b;
    }
    if (json_object_object_get_ex(obj, "pid_file", &v)) {
        const char *s = json_object_get_string(v);
        if (s && s[0]) snprintf(cfg->pid_file, sizeof(cfg->pid_file), "%s", s);
    }
    if (json_object_object_get_ex(obj, "log_file", &v)) {
        const char *s = json_object_get_string(v);
        if (s && s[0]) snprintf(cfg->log_file, sizeof(cfg->log_file), "%s", s);
    }

    if (json_object_object_get_ex(obj, "users", &v) && json_object_is_type(v, json_type_array)) {
        size_t n = json_object_array_length(v);
        cfg->user_count = 0;
        for (size_t i = 0; i < n && cfg->user_count < SS2022_MAX_USERS; i++) {
            struct json_object *uobj = json_object_array_get_idx(v, i);
            if (!uobj || !json_object_is_type(uobj, json_type_object)) continue;
            struct json_object *un = NULL, *up = NULL;
            if (!json_object_object_get_ex(uobj, "password", &up)) continue;
            const char *pw = json_object_get_string(up);
            if (!pw || !pw[0]) continue;
            ss_user_t *u = &cfg->users[cfg->user_count++];
            memset(u, 0, sizeof(*u));
            const char *nm = (json_object_object_get_ex(uobj, "name", &un) && json_object_get_string(un))
                                 ? json_object_get_string(un)
                                 : "user";
            snprintf(u->name, sizeof(u->name), "%s", nm);
            snprintf(u->password, sizeof(u->password), "%s", pw);
        }
    }
}

static struct json_object *load_json_root(const char *path, char *err, size_t err_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        if (err) snprintf(err, err_len, "cannot open config file '%s'", path);
        return NULL;
    }
    struct stat st;
    if (fstat(fileno(fp), &st) != 0 || !S_ISREG(st.st_mode)) {
        fclose(fp);
        if (err) snprintf(err, err_len, "config path '%s' is not a regular file", path);
        return NULL;
    }
    if ((st.st_mode & S_IROTH) != 0) {
        LOG_WARN("Config file '%s' is world-readable (mode %04o); recommend chmod 0640 or 0600",
                 path, (unsigned)(st.st_mode & 0777));
    }
    if (st.st_size <= 0 || st.st_size > 4 * 1024 * 1024) {
        fclose(fp);
        if (err) snprintf(err, err_len, "invalid config file size");
        return NULL;
    }
    size_t fsz = (size_t)st.st_size;
    char *buf = (char *)malloc(fsz + 1);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    size_t rd = fread(buf, 1, fsz, fp);
    fclose(fp);
    buf[rd] = '\0';

    struct json_object *root = json_tokener_parse(buf);
    sodium_memzero(buf, fsz);
    free(buf);
    if (!root || !json_object_is_type(root, json_type_object)) {
        if (root) json_object_put(root);
        if (err) snprintf(err, err_len, "JSON parse error in '%s'", path);
        return NULL;
    }
    return root;
}

int ss_srv_config_load_file(ss_srv_config_t *cfg, const char *path, char *err, size_t err_len) {
    if (!cfg || !path) return -1;
    struct json_object *root = load_json_root(path, err, err_len);
    if (!root) return -1;
    parse_server_json_obj(cfg, root);
    json_object_put(root);
    return ss_srv_config_validate_keys(cfg, err, err_len);
}

int ss_srv_bundle_load_file(ss_srv_bundle_t *bundle, const char *path, char *err, size_t err_len) {
    if (!bundle || !path) return -1;
    struct json_object *root = load_json_root(path, err, err_len);
    if (!root) return -1;

    ss_srv_config_t defaults;
    ss_srv_config_init_defaults(&defaults);
    parse_server_json_obj(&defaults, root);
    snprintf(bundle->pid_file, sizeof(bundle->pid_file), "%s", defaults.pid_file);
    snprintf(bundle->log_file, sizeof(bundle->log_file), "%s", defaults.log_file);

    struct json_object *wv = NULL;
    if (json_object_object_get_ex(root, "workers", &wv)) {
        int w = json_object_get_int(wv);
        if (w >= 0 && w <= 32) bundle->workers = w;
    }

    struct json_object *arr = NULL;
    if (json_object_object_get_ex(root, "servers", &arr) && json_object_is_type(arr, json_type_array)) {
        size_t n = json_object_array_length(arr);
        if (n == 0) {
            json_object_put(root);
            if (err) snprintf(err, err_len, "'servers' array is empty");
            return -1;
        }
        if (n > SS2022_MAX_SERVERS) {
            json_object_put(root);
            if (err) snprintf(err, err_len, "too many entries in 'servers' (max %d)", SS2022_MAX_SERVERS);
            return -1;
        }
        bundle->count = 0;
        for (size_t i = 0; i < n; i++) {
            struct json_object *item = json_object_array_get_idx(arr, i);
            if (!item || !json_object_is_type(item, json_type_object)) {
                json_object_put(root);
                if (err) snprintf(err, err_len, "servers[%zu] is not a JSON object", i);
                return -1;
            }
            ss_srv_config_t *s = &bundle->servers[bundle->count];
            *s = defaults;
            s->tag[0] = '\0';
            s->port = 0; /* Require explicit port on each servers[] entry */
            parse_server_json_obj(s, item);
            if (s->port == 0) {
                json_object_put(root);
                if (err) snprintf(err, err_len, "servers[%zu] missing valid 'port'", i);
                return -1;
            }
            char suberr[160] = {0};
            if (ss_srv_config_validate_keys(s, suberr, sizeof(suberr)) != 0) {
                json_object_put(root);
                if (err) snprintf(err, err_len, "servers[%zu] (port %u): %s", i, s->port, suberr);
                return -1;
            }
            /* Check duplicate (listen, port) */
            for (size_t j = 0; j < bundle->count; j++) {
                if (bundle->servers[j].port == s->port &&
                    strcmp(bundle->servers[j].listen, s->listen) == 0) {
                    json_object_put(root);
                    if (err) snprintf(err, err_len, "duplicate listen address %s:%u in servers[%zu] and servers[%zu]",
                                      s->listen, s->port, j, i);
                    return -1;
                }
            }
            bundle->count++;
        }
        json_object_put(root);
        return 0;
    }

    /* Backward-compatible single-port config */
    bundle->count = 1;
    bundle->servers[0] = defaults;
    json_object_put(root);
    return ss_srv_config_validate_keys(&bundle->servers[0], err, err_len);
}
