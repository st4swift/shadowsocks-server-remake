#include "ss2022_srv.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

int ss_addr_from_sockaddr(ss_addr_t *out, const struct sockaddr *sa) {
    if (!out || !sa) return -1;
    memset(out, 0, sizeof(*out));
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        out->atyp = SS_ATYP_IPV4;
        out->u.ipv4 = sin->sin_addr;
        out->port = ntohs(sin->sin_port);
        return 0;
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        /* Unmap IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) to clean IPv4 */
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            out->atyp = SS_ATYP_IPV4;
            memcpy(&out->u.ipv4, sin6->sin6_addr.s6_addr + 12, 4);
            out->port = ntohs(sin6->sin6_port);
            return 0;
        }
        out->atyp = SS_ATYP_IPV6;
        out->u.ipv6 = sin6->sin6_addr;
        out->port = ntohs(sin6->sin6_port);
        return 0;
    }
    return -1;
}

int ss_addr_to_sockaddr(const ss_addr_t *addr, struct sockaddr_storage *ss, socklen_t *ss_len) {
    if (!addr || !ss || !ss_len) return -1;
    memset(ss, 0, sizeof(*ss));
    if (addr->atyp == SS_ATYP_IPV4) {
        struct sockaddr_in *sin = (struct sockaddr_in *)ss;
#ifdef __APPLE__
        sin->sin_len = sizeof(*sin);
#endif
        sin->sin_family = AF_INET;
        sin->sin_addr = addr->u.ipv4;
        sin->sin_port = htons(addr->port);
        *ss_len = sizeof(*sin);
        return 0;
    } else if (addr->atyp == SS_ATYP_IPV6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
#ifdef __APPLE__
        sin6->sin6_len = sizeof(*sin6);
#endif
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = addr->u.ipv6;
        sin6->sin6_port = htons(addr->port);
        *ss_len = sizeof(*sin6);
        return 0;
    }
    return -1;
}

int ss_addr_set_host_port(ss_addr_t *out, const char *host, uint16_t port) {
    if (!out || !host || host[0] == '\0') return -1;
    memset(out, 0, sizeof(*out));
    out->port = port;

    char clean[SS2022_MAX_DOMAIN_LEN + 3];
    size_t hlen = strlen(host);
    if (hlen >= 2 && host[0] == '[' && host[hlen - 1] == ']') {
        if (hlen - 2 > SS2022_MAX_DOMAIN_LEN) return -1;
        memcpy(clean, host + 1, hlen - 2);
        clean[hlen - 2] = '\0';
        host = clean;
    }

    if (inet_pton(AF_INET, host, &out->u.ipv4) == 1) {
        out->atyp = SS_ATYP_IPV4;
        return 0;
    }
    if (inet_pton(AF_INET6, host, &out->u.ipv6) == 1) {
        out->atyp = SS_ATYP_IPV6;
        return 0;
    }
    size_t dlen = strlen(host);
    if (dlen == 0 || dlen > SS2022_MAX_DOMAIN_LEN) return -1;
    out->atyp = SS_ATYP_DOMAIN;
    memcpy(out->u.domain, host, dlen + 1);
    return 0;
}

void ss_addr_format(const ss_addr_t *addr, char *buf, size_t buf_len) {
    if (!addr || !buf || buf_len == 0) return;
    char ip[INET6_ADDRSTRLEN];
    switch (addr->atyp) {
        case SS_ATYP_IPV4:
            inet_ntop(AF_INET, &addr->u.ipv4, ip, sizeof(ip));
            snprintf(buf, buf_len, "%s:%u", ip, addr->port);
            break;
        case SS_ATYP_IPV6:
            inet_ntop(AF_INET6, &addr->u.ipv6, ip, sizeof(ip));
            snprintf(buf, buf_len, "[%s]:%u", ip, addr->port);
            break;
        case SS_ATYP_DOMAIN:
            snprintf(buf, buf_len, "%s:%u", addr->u.domain, addr->port);
            break;
        default:
            snprintf(buf, buf_len, "<invalid>");
            break;
    }
}

int ss_addr_encode_socks(const ss_addr_t *addr, uint8_t *out, size_t out_cap) {
    if (!addr || !out) return -1;
    if (addr->atyp == SS_ATYP_IPV4) {
        if (out_cap < 7) return -1;
        out[0] = SS_ATYP_IPV4;
        memcpy(out + 1, &addr->u.ipv4, 4);
        ss_write_u16be(out + 5, addr->port);
        return 7;
    } else if (addr->atyp == SS_ATYP_IPV6) {
        if (out_cap < 19) return -1;
        out[0] = SS_ATYP_IPV6;
        memcpy(out + 1, &addr->u.ipv6, 16);
        ss_write_u16be(out + 17, addr->port);
        return 19;
    } else if (addr->atyp == SS_ATYP_DOMAIN) {
        size_t dlen = strlen(addr->u.domain);
        if (dlen == 0 || dlen > 255 || out_cap < 4 + dlen) return -1;
        out[0] = SS_ATYP_DOMAIN;
        out[1] = (uint8_t)dlen;
        memcpy(out + 2, addr->u.domain, dlen);
        ss_write_u16be(out + 2 + dlen, addr->port);
        return (int)(4 + dlen);
    }
    return -1;
}

int ss_addr_decode_socks(ss_addr_t *out, const uint8_t *in, size_t in_len) {
    if (!out || !in || in_len < 4) return -1;
    memset(out, 0, sizeof(*out));
    uint8_t atyp = in[0];
    if (atyp == SS_ATYP_IPV4) {
        if (in_len < 7) return -1;
        out->atyp = SS_ATYP_IPV4;
        memcpy(&out->u.ipv4, in + 1, 4);
        out->port = ss_read_u16be(in + 5);
        return 7;
    } else if (atyp == SS_ATYP_IPV6) {
        if (in_len < 19) return -1;
        out->atyp = SS_ATYP_IPV6;
        memcpy(&out->u.ipv6, in + 1, 16);
        out->port = ss_read_u16be(in + 17);
        return 19;
    } else if (atyp == SS_ATYP_DOMAIN) {
        uint8_t dlen = in[1];
        if (dlen == 0 || in_len < (size_t)(4 + dlen)) return -1;
        if (memchr(in + 2, '\0', dlen) != NULL) return -1;
        out->atyp = SS_ATYP_DOMAIN;
        memcpy(out->u.domain, in + 2, dlen);
        out->u.domain[dlen] = '\0';
        out->port = ss_read_u16be(in + 2 + dlen);
        return 4 + (int)dlen;
    }
    return -1;
}

bool ss_addr_is_private_or_loopback(const struct sockaddr *sa) {
    if (!sa) return true;
    if (sa->sa_family == AF_INET) {
        uint32_t ip = ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
        if ((ip >> 24) == 0) return true;                       /* 0.0.0.0/8 ("this" network) */
        if ((ip >> 24) == 127) return true;                     /* 127.0.0.0/8 loopback */
        if ((ip >> 24) == 10) return true;                      /* 10.0.0.0/8 RFC1918 */
        if ((ip & 0xFFC00000U) == 0x64400000U) return true;     /* 100.64.0.0/10 CGNAT / RFC6598 */
        if ((ip & 0xFFF00000U) == 0xAC100000U) return true;     /* 172.16.0.0/12 RFC1918 */
        if ((ip & 0xFFFFFF00U) == 0xC0000000U) return true;     /* 192.0.0.0/24 IETF protocol */
        if ((ip & 0xFFFF0000U) == 0xC0A80000U) return true;     /* 192.168.0.0/16 RFC1918 */
        if ((ip & 0xFFFE0000U) == 0xC6120000U) return true;     /* 198.18.0.0/15 benchmarking */
        if ((ip & 0xFFFF0000U) == 0xA9FE0000U) return true;     /* 169.254.0.0/16 link-local / IMDS */
        if ((ip & 0xF0000000U) == 0xE0000000U) return true;     /* 224.0.0.0/4 multicast */
        if ((ip & 0xF0000000U) == 0xF0000000U) return true;     /* 240.0.0.0/4 reserved & broadcast */
        return false;
    }
    if (sa->sa_family == AF_INET6) {
        const struct in6_addr *a6 = &((const struct sockaddr_in6 *)sa)->sin6_addr;
        if (IN6_IS_ADDR_LOOPBACK(a6) || IN6_IS_ADDR_UNSPECIFIED(a6) ||
            IN6_IS_ADDR_LINKLOCAL(a6) || IN6_IS_ADDR_SITELOCAL(a6) ||
            IN6_IS_ADDR_MULTICAST(a6)) {
            return true;
        }
        if ((a6->s6_addr[0] & 0xFE) == 0xFC) return true; /* fc00::/7 ULA */
        /* IPv4-mapped (::ffff:a.b.c.d), IPv4-compatible (::a.b.c.d), or NAT64 (64:ff9b::a.b.c.d) */
        bool is_nat64 = (a6->s6_addr[0] == 0x00 && a6->s6_addr[1] == 0x64 &&
                         a6->s6_addr[2] == 0xff && a6->s6_addr[3] == 0x9b &&
                         a6->s6_addr[4] == 0 && a6->s6_addr[5] == 0 &&
                         a6->s6_addr[6] == 0 && a6->s6_addr[7] == 0 &&
                         a6->s6_addr[8] == 0 && a6->s6_addr[9] == 0 &&
                         a6->s6_addr[10] == 0 && a6->s6_addr[11] == 0);
        if (IN6_IS_ADDR_V4MAPPED(a6) || IN6_IS_ADDR_V4COMPAT(a6) || is_nat64) {
            struct sockaddr_in sin;
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            memcpy(&sin.sin_addr, a6->s6_addr + 12, 4);
            return ss_addr_is_private_or_loopback((const struct sockaddr *)&sin);
        }
    }
    return false;
}

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

int ss_base64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap) {
    if (!in || !out) return -1;
    uint32_t acc = 0;
    int bits = 0;
    size_t out_len = 0;
    for (size_t i = 0; i < in_len; i++) {
        char c = in[i];
        if (c == '=' || isspace((unsigned char)c)) {
            if (c == '=') break;
            continue;
        }
        int v = b64_val(c);
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (out_len >= out_cap) return -1;
            out[out_len++] = (uint8_t)((acc >> bits) & 0xFF);
        }
    }
    return (int)out_len;
}

int ss_base64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t needed = ((in_len + 2) / 3) * 4 + 1;
    if (!in || !out || out_cap < needed) return -1;
    size_t j = 0;
    for (size_t i = 0; i < in_len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < in_len) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < in_len) v |= (uint32_t)in[i + 2];
        out[j++] = tbl[(v >> 18) & 0x3F];
        out[j++] = tbl[(v >> 12) & 0x3F];
        out[j++] = (i + 1 < in_len) ? tbl[(v >> 6) & 0x3F] : '=';
        out[j++] = (i + 2 < in_len) ? tbl[v & 0x3F] : '=';
    }
    out[j] = '\0';
    return (int)j;
}
