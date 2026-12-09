/*
 * snparse.c - bounded parsers for the StepSecurity WFP callout driver.
 * See snparse.h. No allocation, no C runtime, no reads outside the buffer.
 */
#include "snparse.h"

#define SN_TLS_MAX_RECORD 16384u

static sn_u8 sn_lower(sn_u8 c) {
    return (c >= 'A' && c <= 'Z') ? (sn_u8)(c + ('a' - 'A')) : c;
}

static int sn_is_digit(sn_u8 c) { return c >= '0' && c <= '9'; }

static int sn_host_char(sn_u8 c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || sn_is_digit(c) || c == '-' || c == '.' ||
           c == '_' || c == ':';
}

static int sn_ieq(const sn_u8 *a, const char *b, sn_size n) {
    for (sn_size i = 0; i < n; i++) {
        if (b[i] == 0 || sn_lower(a[i]) != sn_lower((sn_u8)b[i])) {
            return 0;
        }
    }
    return 1;
}

static sn_size sn_strlen(const char *s) {
    sn_size n = 0;
    while (s[n] != 0) {
        n++;
    }
    return n;
}

void sn_normalize_name(const char *src, sn_size srclen, char dst[SN_MAX_NAME + 1]) {
    sn_size n = srclen;
    if (n > 0 && src[n - 1] == '.') {
        n--;
    }
    if (n > SN_MAX_NAME) {
        n = SN_MAX_NAME;
    }
    for (sn_size i = 0; i < n; i++) {
        dst[i] = (char)sn_lower((sn_u8)src[i]);
    }
    dst[n] = 0;
}

int sn_name_matches(const char *pattern, const char *name) {
    sn_size pl = sn_strlen(pattern);
    sn_size nl = sn_strlen(name);
    if (pl > 0 && pattern[pl - 1] == '.') {
        pl--;
    }
    if (nl > 0 && name[nl - 1] == '.') {
        nl--;
    }
    if (pl == 0 || nl == 0) {
        return 0;
    }
    if (pl >= 2 && pattern[0] == '*' && pattern[1] == '.') {
        /* "*.example.com": the name must end with ".example.com" and have at
         * least one character in front of that dot. */
        sn_size sl = pl - 1; /* ".example.com" */
        if (nl <= sl) {
            return 0;
        }
        return sn_ieq((const sn_u8 *)name + (nl - sl), pattern + 1, sl);
    }
    if (pl != nl) {
        return 0;
    }
    return sn_ieq((const sn_u8 *)name, pattern, nl);
}

/* ------------------------------------------------------------------ TLS -- */

static sn_u32 sn_be16(const sn_u8 *p) { return ((sn_u32)p[0] << 8) | p[1]; }
static sn_u32 sn_be24(const sn_u8 *p) { return ((sn_u32)p[0] << 16) | ((sn_u32)p[1] << 8) | p[2]; }

/*
 * Joins the handshake bytes of consecutive handshake records in place:
 * after it, buf[5 .. 5+*hs_len) holds the handshake message contiguously.
 */
static sn_result sn_tls_join(sn_u8 *buf, sn_size len, sn_size *hs_len, sn_size *need) {
    sn_size in = 0;       /* read offset (record headers) */
    sn_size outp = 5;     /* write offset (joined handshake bytes) */
    sn_size want = 0;     /* handshake bytes needed (4 + body), known after 4 bytes */
    int first = 1;
    for (;;) {
        if (len - in < 5) {
            *need = in + 5;
            return SN_NEED_MORE;
        }
        if (buf[in] != 0x16 || buf[in + 1] != 0x03) {
            return first ? SN_NOT_MATCH : SN_MALFORMED; /* interleaved non-handshake record */
        }
        sn_u32 rlen = sn_be16(buf + in + 3);
        if (rlen == 0 || rlen > SN_TLS_MAX_RECORD) {
            return SN_MALFORMED;
        }
        if (len - in - 5 < rlen) {
            *need = in + 5 + rlen;
            return SN_NEED_MORE;
        }
        /* move this record's payload down over the record header(s) */
        sn_size src = in + 5;
        for (sn_size k = 0; k < rlen; k++) {
            buf[outp + k] = buf[src + k];
        }
        outp += rlen;
        in = src + rlen;
        first = 0;
        sn_size have = outp - 5;
        if (want == 0 && have >= 4) {
            if (buf[5] != 0x01) {
                return SN_MALFORMED; /* not a ClientHello */
            }
            want = 4 + (sn_size)sn_be24(buf + 6);
        }
        if (want != 0 && have >= want) {
            *hs_len = want;
            return SN_OK;
        }
    }
}

sn_result sn_parse_tls_sni(sn_u8 *buf, sn_size len, char name[SN_MAX_NAME + 1], sn_size *need) {
    name[0] = 0;
    *need = 0;
    if (len == 0) {
        *need = 5;
        return SN_NEED_MORE;
    }
    if (buf[0] != 0x16 || (len >= 2 && buf[1] != 0x03)) {
        return SN_NOT_MATCH;
    }
    sn_size hs_len = 0;
    sn_result jr = sn_tls_join(buf, len, &hs_len, need);
    if (jr != SN_OK) {
        return jr;
    }
    const sn_u8 *p = buf + 5 + 4;
    sn_u32 hlen = (sn_u32)(hs_len - 4);
    const sn_u8 *end = p + hlen;

    /* legacy_version(2) + random(32) */
    if (end - p < 34) {
        return SN_MALFORMED;
    }
    p += 34;
    /* session_id */
    if (end - p < 1) {
        return SN_MALFORMED;
    }
    sn_u32 n = p[0];
    p += 1;
    if (n > 32 || (sn_size)(end - p) < n) {
        return SN_MALFORMED;
    }
    p += n;
    /* cipher_suites */
    if (end - p < 2) {
        return SN_MALFORMED;
    }
    n = sn_be16(p);
    p += 2;
    if ((sn_size)(end - p) < n) {
        return SN_MALFORMED;
    }
    p += n;
    /* compression_methods */
    if (end - p < 1) {
        return SN_MALFORMED;
    }
    n = p[0];
    p += 1;
    if ((sn_size)(end - p) < n) {
        return SN_MALFORMED;
    }
    p += n;
    if (p == end) {
        return SN_OK; /* no extensions, no SNI */
    }
    if (end - p < 2) {
        return SN_MALFORMED;
    }
    n = sn_be16(p);
    p += 2;
    if ((sn_size)(end - p) < n) {
        return SN_MALFORMED;
    }
    const sn_u8 *xend = p + n;
    int seen_sni = 0;
    while (p < xend) {
        if (xend - p < 4) {
            return SN_MALFORMED;
        }
        sn_u32 etype = sn_be16(p);
        sn_u32 elen = sn_be16(p + 2);
        p += 4;
        if ((sn_size)(xend - p) < elen) {
            return SN_MALFORMED;
        }
        if (etype == 0) { /* server_name */
            if (seen_sni) {
                return SN_MALFORMED; /* duplicate extension */
            }
            seen_sni = 1;
            const sn_u8 *q = p;
            const sn_u8 *qend = p + elen;
            if (qend - q < 2) {
                return SN_MALFORMED;
            }
            sn_u32 listlen = sn_be16(q);
            q += 2;
            if ((sn_size)(qend - q) != listlen) {
                return SN_MALFORMED;
            }
            while (q < qend) {
                if (qend - q < 3) {
                    return SN_MALFORMED;
                }
                sn_u8 ntype = q[0];
                sn_u32 nlen = sn_be16(q + 1);
                q += 3;
                if ((sn_size)(qend - q) < nlen) {
                    return SN_MALFORMED;
                }
                if (ntype == 0) { /* host_name */
                    if (name[0] != 0 || nlen == 0 || nlen > SN_MAX_NAME + 1) {
                        return SN_MALFORMED;
                    }
                    for (sn_u32 i = 0; i < nlen; i++) {
                        if (!sn_host_char(q[i]) || q[i] == ':') {
                            return SN_MALFORMED;
                        }
                    }
                    sn_normalize_name((const char *)q, nlen, name);
                    if (name[0] == 0) {
                        return SN_MALFORMED;
                    }
                }
                q += nlen;
            }
        }
        p += elen;
    }
    return SN_OK;
}

/* ----------------------------------------------------------------- HTTP -- */

/* Finds "\r\n\r\n"; returns the length up to and including it, or 0. */
static sn_size sn_find_header_end(const sn_u8 *buf, sn_size len) {
    for (sn_size i = 3; i < len; i++) {
        if (buf[i] == '\n' && buf[i - 1] == '\r' && buf[i - 2] == '\n' && buf[i - 3] == '\r') {
            return i + 1;
        }
    }
    return 0;
}

static int sn_parse_port(const sn_u8 *p, sn_size n, sn_u16 *port) {
    if (n == 0 || n > 5) {
        return 0;
    }
    sn_u32 v = 0;
    for (sn_size i = 0; i < n; i++) {
        if (!sn_is_digit(p[i])) {
            return 0;
        }
        v = v * 10 + (sn_u32)(p[i] - '0');
    }
    if (v == 0 || v > 65535) {
        return 0;
    }
    *port = (sn_u16)v;
    return 1;
}

/*
 * authority = host [":" port] | "[" v6 "]" [":" port]. No userinfo.
 * require_port: CONNECT needs an explicit port.
 */
static int sn_parse_authority(const sn_u8 *p, sn_size n, int require_port, char host[SN_MAX_NAME + 1],
                              sn_u16 *port) {
    *port = 0;
    host[0] = 0;
    if (n == 0) {
        return 0;
    }
    const sn_u8 *h = p;
    sn_size hl;
    const sn_u8 *rest;
    sn_size restl;
    if (p[0] == '[') {
        sn_size i = 1;
        while (i < n && p[i] != ']') {
            i++;
        }
        if (i >= n) {
            return 0;
        }
        h = p + 1;
        hl = i - 1;
        rest = p + i + 1;
        restl = n - i - 1;
        for (sn_size k = 0; k < hl; k++) {
            sn_u8 c = h[k];
            if (!(sn_is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':' || c == '.')) {
                return 0;
            }
        }
    } else {
        sn_size i = 0;
        while (i < n && p[i] != ':') {
            i++;
        }
        hl = i;
        rest = p + i;
        restl = n - i;
        for (sn_size k = 0; k < hl; k++) {
            if (!sn_host_char(h[k]) || h[k] == ':') {
                return 0;
            }
        }
    }
    if (hl == 0 || hl > SN_MAX_NAME + 1) {
        return 0;
    }
    if (restl > 0) {
        if (rest[0] != ':' || !sn_parse_port(rest + 1, restl - 1, port)) {
            return 0;
        }
    } else if (require_port) {
        return 0;
    }
    sn_normalize_name((const char *)h, hl, host);
    return host[0] != 0;
}

static const char sn_h2_preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

sn_result sn_parse_http_request(const sn_u8 *buf, sn_size len, sn_size max_header, sn_http_request *req) {
    sn_size i;
    req->kind = SN_HTTP_OTHER;
    req->host[0] = 0;
    req->port = 0;
    req->has_host = 0;
    req->header_host[0] = 0;
    req->has_header_host = 0;
    req->header_len = 0;
    req->content_length = 0;
    req->chunked = 0;
    req->http2_preface = 0;

    if (len == 0) {
        return SN_NEED_MORE;
    }
    /* RFC 9112 2.2: servers ignore at least one empty line before a request. */
    sn_size skip = 0;
    while (skip < len && (buf[skip] == '\r' || buf[skip] == '\n')) {
        if (skip >= 8) {
            return SN_MALFORMED;
        }
        skip++;
    }
    if (skip > 0) {
        if (skip == len) {
            return SN_NEED_MORE;
        }
        sn_result r = sn_parse_http_request(buf + skip, len - skip, max_header > skip ? max_header - skip : 0, req);
        if (r == SN_OK) {
            req->header_len += skip;
        }
        return r == SN_NOT_MATCH ? SN_MALFORMED : r;
    }
    /* method token: 1..16 upper-case letters then a space */
    for (i = 0; i < len && i <= 16; i++) {
        if (buf[i] == ' ') {
            break;
        }
        if (buf[i] < 'A' || buf[i] > 'Z') {
            return SN_NOT_MATCH;
        }
    }
    if (i == 0 || i > 16) {
        return SN_NOT_MATCH;
    }
    if (i == len) {
        return SN_NEED_MORE;
    }
    sn_size mlen = i;

    if (mlen == 3 && sn_ieq(buf, "PRI", 3)) {
        sn_size pl = sizeof(sn_h2_preface) - 1;
        sn_size cmp = len < pl ? len : pl;
        for (sn_size k = 0; k < cmp; k++) {
            if (buf[k] != (sn_u8)sn_h2_preface[k]) {
                return SN_MALFORMED;
            }
        }
        if (len < pl) {
            return SN_NEED_MORE;
        }
        req->http2_preface = 1;
        req->header_len = pl;
        return SN_OK;
    }

    sn_size scan = len < max_header ? len : max_header;
    sn_size hend = sn_find_header_end(buf, scan);
    if (hend == 0) {
        return len >= max_header ? SN_MALFORMED : SN_NEED_MORE;
    }
    req->header_len = hend;

    /* request line */
    sn_size le = 0;
    while (le + 1 < hend && !(buf[le] == '\r' && buf[le + 1] == '\n')) {
        if (buf[le] == '\n' || buf[le] == 0) {
            return SN_MALFORMED; /* bare LF / NUL */
        }
        le++;
    }
    sn_size t0 = mlen + 1;
    sn_size t1 = t0;
    while (t1 < le && buf[t1] != ' ') {
        t1++;
    }
    if (t1 == t0 || t1 >= le) {
        return SN_MALFORMED;
    }
    /* version */
    if (le - (t1 + 1) != 8 || !sn_ieq(buf + t1 + 1, "HTTP/1.", 7) || !sn_is_digit(buf[t1 + 8])) {
        return SN_MALFORMED;
    }
    const sn_u8 *target = buf + t0;
    sn_size tl = t1 - t0;
    for (sn_size k = 0; k < tl; k++) {
        if (target[k] <= 0x20 || target[k] >= 0x7f) {
            return SN_MALFORMED;
        }
    }

    if (mlen == 7 && sn_ieq(buf, "CONNECT", 7)) {
        req->kind = SN_HTTP_CONNECT;
        if (!sn_parse_authority(target, tl, 1, req->host, &req->port)) {
            return SN_MALFORMED;
        }
        req->has_host = 1;
    } else if (target[0] == '/' || (tl == 1 && target[0] == '*')) {
        req->kind = SN_HTTP_ORIGIN;
    } else if ((tl > 7 && sn_ieq(target, "http://", 7)) || (tl > 8 && sn_ieq(target, "https://", 8))) {
        sn_size s = sn_ieq(target, "http://", 7) ? 7 : 8;
        sn_size e = s;
        while (e < tl && target[e] != '/' && target[e] != '?' && target[e] != '#') {
            if (target[e] == '@') {
                return SN_MALFORMED; /* userinfo */
            }
            e++;
        }
        req->kind = SN_HTTP_ABSOLUTE;
        if (!sn_parse_authority(target + s, e - s, 0, req->host, &req->port)) {
            return SN_MALFORMED;
        }
        if (req->port == 0) {
            req->port = s == 8 ? 443 : 80; /* scheme default */
        }
        req->has_host = 1;
    } else {
        return SN_MALFORMED; /* authority-form without CONNECT, or garbage */
    }

    /* header fields */
    int seen_host = 0, seen_cl = 0, seen_te = 0;
    sn_size p = le + 2;
    while (p + 1 < hend) {
        sn_size e = p;
        while (e + 1 < hend && !(buf[e] == '\r' && buf[e + 1] == '\n')) {
            if (buf[e] == '\n' || buf[e] == 0) {
                return SN_MALFORMED;
            }
            e++;
        }
        if (e == p) {
            break; /* blank line */
        }
        if (buf[p] == ' ' || buf[p] == '\t') {
            return SN_MALFORMED; /* obsolete line folding */
        }
        sn_size c = p;
        while (c < e && buf[c] != ':') {
            if (buf[c] == ' ' || buf[c] == '\t') {
                return SN_MALFORMED; /* whitespace before colon */
            }
            c++;
        }
        if (c == e || c == p) {
            return SN_MALFORMED;
        }
        sn_size nl = c - p;
        sn_size v = c + 1;
        while (v < e && (buf[v] == ' ' || buf[v] == '\t')) {
            v++;
        }
        sn_size ve = e;
        while (ve > v && (buf[ve - 1] == ' ' || buf[ve - 1] == '\t')) {
            ve--;
        }
        if (nl == 4 && sn_ieq(buf + p, "host", 4)) {
            if (seen_host) {
                return SN_MALFORMED;
            }
            seen_host = 1;
            if (req->kind == SN_HTTP_ORIGIN) {
                if (!sn_parse_authority(buf + v, ve - v, 0, req->host, &req->port)) {
                    return SN_MALFORMED;
                }
                req->has_host = 1;
            } else {
                sn_u16 hport = 0;
                req->has_header_host = sn_parse_authority(buf + v, ve - v, 0, req->header_host, &hport);
                if (!req->has_header_host) {
                    req->header_host[0] = 0;
                }
            }
        } else if (nl == 14 && sn_ieq(buf + p, "content-length", 14)) {
            if (seen_cl || ve == v || ve - v > 18) {
                return SN_MALFORMED;
            }
            seen_cl = 1;
            sn_u64 cl = 0;
            for (sn_size k = v; k < ve; k++) {
                if (!sn_is_digit(buf[k])) {
                    return SN_MALFORMED;
                }
                cl = cl * 10 + (sn_u64)(buf[k] - '0');
            }
            req->content_length = cl;
        } else if (nl == 17 && sn_ieq(buf + p, "transfer-encoding", 17)) {
            seen_te = 1;
            for (sn_size k = v; k + 7 <= ve; k++) {
                if (sn_ieq(buf + k, "chunked", 7)) {
                    req->chunked = 1;
                }
            }
            if (!req->chunked) {
                return SN_MALFORMED; /* other codings: body length unknown */
            }
        }
        p = e + 2;
    }
    if (seen_cl && seen_te) {
        return SN_MALFORMED; /* request smuggling shape */
    }
    return SN_OK;
}

sn_result sn_parse_http_status(const sn_u8 *buf, sn_size len, int *status) {
    static const char pfx[] = "HTTP/1.";
    *status = 0;
    sn_size cmp = len < 7 ? len : 7;
    for (sn_size i = 0; i < cmp; i++) {
        if (buf[i] != (sn_u8)pfx[i]) {
            return SN_NOT_MATCH;
        }
    }
    if (len < 12) {
        return SN_NEED_MORE;
    }
    if (!sn_is_digit(buf[7]) || buf[8] != ' ' || !sn_is_digit(buf[9]) || !sn_is_digit(buf[10]) ||
        !sn_is_digit(buf[11])) {
        return SN_MALFORMED;
    }
    *status = (buf[9] - '0') * 100 + (buf[10] - '0') * 10 + (buf[11] - '0');
    return SN_OK;
}

/* ------------------------------------------------------------- chunked -- */

enum {
    SN_CK_SIZE = 0,   /* hex digits */
    SN_CK_EXT,        /* ";ext..." until CR */
    SN_CK_SIZE_LF,    /* LF after the size line */
    SN_CK_DATA,       /* chunk bytes */
    SN_CK_DATA_CR,
    SN_CK_DATA_LF,
    SN_CK_TRAILER_START,
    SN_CK_TRAILER,    /* a trailer field line until CR */
    SN_CK_TRAILER_LF,
    SN_CK_FINAL_LF,
    SN_CK_DONE
};

#define SN_CK_MAX_DIGITS 15u
#define SN_CK_MAX_EXT 256u
#define SN_CK_MAX_TRAILERS 8192u

void sn_chunk_init(sn_chunk_state *cs) {
    cs->st = SN_CK_SIZE;
    cs->remaining = 0;
    cs->digits = 0;
    cs->linelen = 0;
    cs->trailer_total = 0;
}

static int sn_hex(sn_u8 c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

sn_result sn_chunk_consume(sn_chunk_state *cs, const sn_u8 *buf, sn_size len, sn_size *used) {
    sn_size i = 0;
    *used = 0;
    while (i < len) {
        sn_u8 c = buf[i];
        switch (cs->st) {
        case SN_CK_SIZE: {
            int h = sn_hex(c);
            if (h >= 0) {
                if (++cs->digits > SN_CK_MAX_DIGITS) {
                    return SN_MALFORMED;
                }
                cs->remaining = (cs->remaining << 4) | (sn_u64)h;
            } else if (cs->digits == 0) {
                return SN_MALFORMED;
            } else if (c == ';') {
                cs->st = SN_CK_EXT;
                cs->linelen = 0;
            } else if (c == '\r') {
                cs->st = SN_CK_SIZE_LF;
            } else {
                return SN_MALFORMED; /* no whitespace or bare LF tolerated */
            }
            i++;
            break;
        }
        case SN_CK_EXT:
            if (c == '\r') {
                cs->st = SN_CK_SIZE_LF;
            } else if (c == '\n' || c == 0 || ++cs->linelen > SN_CK_MAX_EXT) {
                return SN_MALFORMED;
            }
            i++;
            break;
        case SN_CK_SIZE_LF:
            if (c != '\n') {
                return SN_MALFORMED;
            }
            i++;
            cs->digits = 0;
            cs->st = cs->remaining == 0 ? SN_CK_TRAILER_START : SN_CK_DATA;
            break;
        case SN_CK_DATA: {
            sn_size n = len - i;
            if ((sn_u64)n > cs->remaining) {
                n = (sn_size)cs->remaining;
            }
            cs->remaining -= n;
            i += n;
            if (cs->remaining == 0) {
                cs->st = SN_CK_DATA_CR;
            }
            break;
        }
        case SN_CK_DATA_CR:
            if (c != '\r') {
                return SN_MALFORMED;
            }
            cs->st = SN_CK_DATA_LF;
            i++;
            break;
        case SN_CK_DATA_LF:
            if (c != '\n') {
                return SN_MALFORMED;
            }
            cs->st = SN_CK_SIZE;
            i++;
            break;
        case SN_CK_TRAILER_START:
            if (c == '\r') {
                cs->st = SN_CK_FINAL_LF;
            } else if (c == '\n' || c == ' ' || c == '\t') {
                return SN_MALFORMED;
            } else {
                cs->st = SN_CK_TRAILER;
                if (++cs->trailer_total > SN_CK_MAX_TRAILERS) {
                    return SN_MALFORMED;
                }
            }
            i++;
            break;
        case SN_CK_TRAILER:
            if (c == '\r') {
                cs->st = SN_CK_TRAILER_LF;
            } else if (c == '\n' || c == 0 || ++cs->trailer_total > SN_CK_MAX_TRAILERS) {
                return SN_MALFORMED;
            }
            i++;
            break;
        case SN_CK_TRAILER_LF:
            if (c != '\n') {
                return SN_MALFORMED;
            }
            cs->st = SN_CK_TRAILER_START;
            i++;
            break;
        case SN_CK_FINAL_LF:
            if (c != '\n') {
                return SN_MALFORMED;
            }
            i++;
            cs->st = SN_CK_DONE;
            *used = i;
            return SN_OK;
        default:
            return SN_MALFORMED;
        }
    }
    *used = i;
    return SN_NEED_MORE;
}

sn_u64 sn_chunk_data_left(const sn_chunk_state *cs) { return cs->st == SN_CK_DATA ? cs->remaining : 0; }

void sn_chunk_skip(sn_chunk_state *cs, sn_u64 n) {
    if (cs->st != SN_CK_DATA || n > cs->remaining) {
        return;
    }
    cs->remaining -= n;
    if (cs->remaining == 0) {
        cs->st = SN_CK_DATA_CR;
    }
}

/* ------------------------------------------------------------------ DNS -- */

sn_result sn_parse_dns_query(const sn_u8 *msg, sn_size len, char name[SN_MAX_NAME + 1], sn_u16 *qtype,
                             sn_size *question_end) {
    name[0] = 0;
    *qtype = 0;
    *question_end = 0;
    if (len < 12) {
        return SN_MALFORMED;
    }
    if ((msg[2] & 0x80) != 0 || (msg[2] & 0x78) != 0) {
        return SN_NOT_MATCH; /* a response, or not a standard query */
    }
    if (sn_be16(msg + 4) != 1) {
        return SN_NOT_MATCH; /* zero or several questions: nobody sends that */
    }
    sn_size off = 12;
    sn_size out = 0;
    sn_size after = 0; /* where the question continues after the first pointer; 0 = none yet */
    int jumps = 0;
    for (;;) {
        if (off >= len) {
            return SN_MALFORMED;
        }
        sn_u8 l = msg[off++];
        if (l == 0) {
            break;
        }
        if ((l & 0xC0) == 0xC0) {
            /* a compression pointer: no client writes one in a question, but servers
             * accept it, so it must not be a way around the name check. Follow it
             * inside this message, a bounded number of times (no loops). */
            if (off >= len || ++jumps > 16) {
                return SN_MALFORMED;
            }
            sn_size target = ((sn_size)(l & 0x3F) << 8) | msg[off];
            if (after == 0) {
                after = off + 1;
            }
            if (target < 12 || target >= len) {
                return SN_MALFORMED;
            }
            off = target;
            continue;
        }
        if ((l & 0xC0) != 0) {
            return SN_NOT_MATCH; /* extended label type */
        }
        if (off + l > len) {
            return SN_MALFORMED;
        }
        if (out + (out ? 1u : 0u) + l > 253) {
            return SN_MALFORMED;
        }
        if (out) {
            name[out++] = '.';
        }
        for (sn_u8 i = 0; i < l; i++) {
            sn_u8 c = msg[off + i];
            if (c == '.' || c == 0) {
                return SN_NOT_MATCH; /* not the name it would look like as text */
            }
            name[out++] = (char)sn_lower(c);
        }
        off += l;
    }
    name[out] = 0;
    if (after != 0) {
        off = after; /* QTYPE/QCLASS follow the pointer, not the name it points to */
    }
    if (off + 4 > len) {
        return SN_MALFORMED;
    }
    *qtype = (sn_u16)sn_be16(msg + off);
    *question_end = off + 4;
    return SN_OK;
}

int sn_dns_question_compressed(const sn_u8 *msg, sn_size question_end) {
    /* walk the labels as written (no jumps) until the root label or a pointer */
    sn_size off = 12;
    while (off < question_end) {
        sn_u8 l = msg[off];
        if (l == 0) {
            return 0;
        }
        if ((l & 0xC0) == 0xC0) {
            return 1;
        }
        off += 1u + l;
    }
    return 0;
}

sn_size sn_build_dns_nxdomain(const sn_u8 *query, sn_size question_end, sn_u8 *out, sn_size cap) {
    if (question_end < 12 + 1 + 4 || question_end > cap) {
        return 0;
    }
    for (sn_size i = 0; i < question_end; i++) {
        out[i] = query[i];
    }
    out[2] = (sn_u8)(0x80 | (query[2] & 0x79)); /* QR, opcode, RD kept; AA, TC cleared */
    out[3] = (sn_u8)(0x83 | (query[3] & 0x10)); /* RA, CD kept, RCODE = 3 (NXDOMAIN); no SOA, so
                                                   nothing is negative-cached from it */
    out[4] = 0;
    out[5] = 1; /* QDCOUNT */
    for (int i = 6; i < 12; i++) {
        out[i] = 0; /* ANCOUNT, NSCOUNT, ARCOUNT */
    }
    return question_end;
}

/* ----------------------------------------------------------- name table -- */

static sn_u32 sn_hash(const char *s, sn_size n, int wild) {
    sn_u32 h = 2166136261u ^ (wild ? 0x5bd1e995u : 0u);
    for (sn_size i = 0; i < n; i++) {
        h ^= (sn_u8)s[i];
        h *= 16777619u;
    }
    return h;
}

sn_u32 sn_nametab_buckets(sn_u32 n) {
    sn_u32 b = 16;
    while (b < 2 * n && b < 0x40000000u) {
        b <<= 1;
    }
    return b;
}

int sn_name_entry_valid(const sn_name_entry *e) {
    if (e->len == 0 || e->len > 253 + 2 || e->name[e->len] != 0 || e->action > SN_ACT_EXEMPT ||
        (e->flags & ~SN_NAME_FLAG_GLOBAL) != 0 || e->reserved != 0) {
        return 0;
    }
    sn_size i = 0;
    if (e->len >= 2 && e->name[0] == '*' && e->name[1] == '.') {
        i = 2;
        if (e->len == 2) {
            return 0;
        }
    }
    if (e->name[i] == '.' || e->name[e->len - 1] == '.') {
        return 0;
    }
    for (; i < e->len; i++) {
        sn_u8 c = (sn_u8)e->name[i];
        int ok = (c >= 'a' && c <= 'z') || sn_is_digit(c) || c == '-' || c == '_' || c == '.' || c == ':';
        if (!ok || (c == '.' && e->name[i + 1] == '.')) {
            return 0;
        }
    }
    return 1;
}

static void sn_entry_key(const sn_name_entry *e, const char **k, sn_size *kl, int *wild) {
    if (e->len >= 2 && e->name[0] == '*' && e->name[1] == '.') {
        *k = e->name + 2;
        *kl = e->len - 2u;
        *wild = 1;
    } else {
        *k = e->name;
        *kl = e->len;
        *wild = 0;
    }
}

void sn_nametab_build(sn_nametab *t, const sn_name_entry *e, sn_u32 n, sn_u32 *bucket, sn_u32 nbuckets, sn_u32 *next) {
    t->e = e;
    t->n = n;
    t->bucket = bucket;
    t->next = next;
    t->mask = nbuckets - 1;
    t->deny = 0;
    for (sn_u32 i = 0; i < nbuckets; i++) {
        bucket[i] = 0;
    }
    /* insert in reverse so each chain lists entries in their original order */
    for (sn_u32 j = n; j > 0; j--) {
        sn_u32 i = j - 1;
        const char *k;
        sn_size kl;
        int wild;
        sn_entry_key(&e[i], &k, &kl, &wild);
        sn_u32 b = sn_hash(k, kl, wild) & t->mask;
        next[i] = bucket[b];
        bucket[b] = i + 1;
        if (e[i].action == SN_ACT_BLOCK || e[i].action == SN_ACT_AUDIT) {
            t->deny++;
        }
    }
}

static int sn_rank(sn_u8 action, sn_u8 flags) {
    switch (action) {
    case SN_ACT_EXEMPT:
        return 4;
    case SN_ACT_BLOCK:
        return (flags & SN_NAME_FLAG_GLOBAL) ? 3 : 2;
    case SN_ACT_AUDIT:
        return 1;
    }
    return 0;
}

static void sn_lookup_key(const sn_nametab *t, const char *k, sn_size kl, int wild, sn_u16 port, sn_name_match *m) {
    sn_u32 i = t->bucket[sn_hash(k, kl, wild) & t->mask];
    while (i != 0) {
        const sn_name_entry *e = &t->e[i - 1];
        i = t->next[i - 1];
        const char *ek;
        sn_size ekl;
        int ew;
        sn_entry_key(e, &ek, &ekl, &ew);
        if (ew != wild || ekl != kl || !sn_ieq((const sn_u8 *)k, ek, kl)) {
            continue;
        }
        if (e->port != 0 && e->port != port) {
            continue;
        }
        if (e->action == SN_ACT_ALLOW) {
            m->allow = 1;
            continue;
        }
        if (!m->found || sn_rank(e->action, e->flags) > sn_rank(m->action, m->flags)) {
            m->found = 1;
            m->action = e->action;
            m->flags = e->flags;
        }
    }
}

void sn_nametab_lookup(const sn_nametab *t, const char *name, sn_u16 port, sn_name_match *m) {
    m->allow = 0;
    m->action = SN_ACT_ALLOW;
    m->flags = 0;
    m->found = 0;
    if (t == 0 || t->n == 0 || name == 0 || name[0] == 0) {
        return;
    }
    sn_size nl = sn_strlen(name);
    sn_lookup_key(t, name, nl, 0, port, m);
    /* proper suffixes, for "*." entries: b.example.com, example.com, com */
    for (sn_size i = 0; i < nl; i++) {
        if (name[i] == '.' && i + 1 < nl) {
            sn_lookup_key(t, name + i + 1, nl - i - 1, 1, port, m);
        }
    }
}

/* ------------------------------------------------------------ IP rules ---- */

static sn_u32 sn_addr_bytes(sn_u16 family) { return family == SN_FAMILY_V4 ? 4u : 16u; }

int sn_rule_entry_valid(const sn_rule_entry *r) {
    if (r->family != SN_FAMILY_V4 && r->family != SN_FAMILY_V6) {
        return 0;
    }
    if (r->action != SN_RULE_ALLOW && r->action != SN_RULE_BLOCK) {
        return 0;
    }
    if (r->plen > (r->family == SN_FAMILY_V4 ? 32 : 128)) {
        return 0;
    }
    return (r->flags & ~SN_RULE_FLAG_IP_ONLY) == 0;
}

/* addr with the bits past plen cleared (and bytes past the family's length) */
static void sn_mask_addr(sn_u8 out[16], const sn_u8 *addr, sn_u16 family, sn_u32 plen) {
    sn_u32 nb = sn_addr_bytes(family);
    for (sn_u32 i = 0; i < 16; i++) {
        sn_u8 b = i < nb ? addr[i] : 0;
        if (plen >= (i + 1) * 8) {
            out[i] = b;
        } else if (plen > i * 8) {
            out[i] = (sn_u8)(b & (sn_u8)(0xFF << (8 - (plen - i * 8))));
        } else {
            out[i] = 0;
        }
    }
}

static int sn_addr_cmp(const sn_u8 *a, const sn_u8 *b) {
    for (int i = 0; i < 16; i++) {
        if (a[i] != b[i]) {
            return a[i] < b[i] ? -1 : 1;
        }
    }
    return 0;
}

static int sn_rule_cmp(const sn_rule_entry *a, const sn_rule_entry *b) {
    if (a->family != b->family) {
        return a->family < b->family ? -1 : 1;
    }
    if (a->plen != b->plen) {
        return a->plen < b->plen ? -1 : 1;
    }
    return sn_addr_cmp(a->addr, b->addr);
}

static void sn_rule_swap(sn_rule_entry *a, sn_rule_entry *b) {
    sn_rule_entry t = *a;
    *a = *b;
    *b = t;
}

/* heap sort: no recursion, no allocation, O(n log n) whatever the input */
static void sn_rule_sift(sn_rule_entry *e, sn_u32 root, sn_u32 n) {
    for (;;) {
        sn_u32 c = 2 * root + 1;
        if (c >= n) {
            return;
        }
        if (c + 1 < n && sn_rule_cmp(&e[c], &e[c + 1]) < 0) {
            c++;
        }
        if (sn_rule_cmp(&e[root], &e[c]) >= 0) {
            return;
        }
        sn_rule_swap(&e[root], &e[c]);
        root = c;
    }
}

void sn_ruletab_build(sn_ruletab *t, sn_rule_entry *e, sn_u32 n, sn_rule_group *groups) {
    for (sn_u32 i = 0; i < n; i++) {
        sn_u8 m[16];
        sn_mask_addr(m, e[i].addr, e[i].family, e[i].plen);
        for (int k = 0; k < 16; k++) {
            e[i].addr[k] = m[k];
        }
    }
    for (sn_u32 i = n / 2; i-- > 0;) {
        sn_rule_sift(e, i, n);
    }
    for (sn_u32 end = n; end > 1; end--) {
        sn_rule_swap(&e[0], &e[end - 1]);
        sn_rule_sift(e, 0, end - 1);
    }
    sn_u32 ng = 0;
    for (sn_u32 i = 0; i < n; i++) {
        if (ng == 0 || groups[ng - 1].family != e[i].family || groups[ng - 1].plen != e[i].plen) {
            if (ng == SN_RULE_MAX_GROUPS) {
                break; /* cannot happen with valid entries */
            }
            groups[ng].family = e[i].family;
            groups[ng].plen = e[i].plen;
            groups[ng].reserved = 0;
            groups[ng].start = i;
            ng++;
        }
        groups[ng - 1].end = i + 1;
    }
    t->e = e;
    t->n = n;
    t->g = groups;
    t->ngroups = ng;
}

sn_u8 sn_ruletab_lookup(const sn_ruletab *t, sn_u16 family, const sn_u8 *addr, sn_u16 port, sn_u8 proto,
                        int *ip_only) {
    sn_u8 result = 0;
    *ip_only = 0;
    if (t == 0) {
        return 0;
    }
    for (sn_u32 gi = 0; gi < t->ngroups; gi++) {
        const sn_rule_group *g = &t->g[gi];
        if (g->family != family) {
            continue;
        }
        sn_u8 key[16];
        sn_mask_addr(key, addr, family, g->plen);
        /* first entry >= key */
        sn_u32 lo = g->start, hi = g->end;
        while (lo < hi) {
            sn_u32 mid = lo + (hi - lo) / 2;
            if (sn_addr_cmp(t->e[mid].addr, key) < 0) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        for (sn_u32 i = lo; i < g->end && sn_addr_cmp(t->e[i].addr, key) == 0; i++) {
            const sn_rule_entry *r = &t->e[i];
            if ((r->port != 0 && r->port != port) || (r->proto != 0 && r->proto != proto)) {
                continue;
            }
            if (r->action == SN_RULE_BLOCK) {
                *ip_only = 0;
                return SN_RULE_BLOCK;
            }
            result = SN_RULE_ALLOW;
            if (r->flags & SN_RULE_FLAG_IP_ONLY) {
                *ip_only = 1;
            }
        }
    }
    return result;
}
