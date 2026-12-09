/*
 * User-mode unit tests for snparse.c (the same file the driver compiles).
 * Build and run: make -C driver/stepnet/tests test
 */
#include <stdio.h>
#include <string.h>

#include "../snparse.h"

static int failures = 0;
#define CHECK(cond)                                                                                                    \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                                     \
            failures++;                                                                                                \
        }                                                                                                              \
    } while (0)

/* Builds a TLS ClientHello record with the given SNI ("" = no SNI extension). */
static size_t make_client_hello(unsigned char *out, const char *sni, int extra_ext) {
    unsigned char body[1024];
    size_t n = 0;
    body[n++] = 0x03;
    body[n++] = 0x03; /* legacy_version */
    memset(body + n, 0xAB, 32);
    n += 32;          /* random */
    body[n++] = 0;    /* session id */
    body[n++] = 0;
    body[n++] = 2;    /* cipher suites len */
    body[n++] = 0x13;
    body[n++] = 0x01;
    body[n++] = 1;    /* compression len */
    body[n++] = 0;
    size_t extlen_pos = n;
    n += 2;
    size_t ext_start = n;
    if (extra_ext) { /* an unrelated extension first */
        body[n++] = 0x00;
        body[n++] = 0x2b;
        body[n++] = 0;
        body[n++] = 3;
        body[n++] = 2;
        body[n++] = 0x03;
        body[n++] = 0x04;
    }
    if (sni[0]) {
        size_t sl = strlen(sni);
        body[n++] = 0;
        body[n++] = 0; /* server_name */
        body[n++] = (unsigned char)((sl + 5) >> 8);
        body[n++] = (unsigned char)(sl + 5);
        body[n++] = (unsigned char)((sl + 3) >> 8);
        body[n++] = (unsigned char)(sl + 3);
        body[n++] = 0; /* host_name */
        body[n++] = (unsigned char)(sl >> 8);
        body[n++] = (unsigned char)sl;
        memcpy(body + n, sni, sl);
        n += sl;
    }
    size_t extlen = n - ext_start;
    body[extlen_pos] = (unsigned char)(extlen >> 8);
    body[extlen_pos + 1] = (unsigned char)extlen;

    size_t o = 0;
    out[o++] = 0x16;
    out[o++] = 0x03;
    out[o++] = 0x01;
    size_t rlen = n + 4;
    out[o++] = (unsigned char)(rlen >> 8);
    out[o++] = (unsigned char)rlen;
    out[o++] = 0x01;
    out[o++] = 0;
    out[o++] = (unsigned char)(n >> 8);
    out[o++] = (unsigned char)n;
    memcpy(out + o, body, n);
    return o + n;
}

/* the TLS parser joins records in place: always parse a copy */
static sn_result tls(const unsigned char *b, size_t n, char *name, size_t *need) {
    static unsigned char tmp[20000];
    memcpy(tmp, b, n);
    return sn_parse_tls_sni(tmp, n, name, need);
}

/* re-frames one record into records of at most `frag` payload bytes */
static size_t fragment(const unsigned char *rec, size_t n, size_t frag, unsigned char *out) {
    size_t body = n - 5, o = 0;
    for (size_t off = 0; off < body; off += frag) {
        size_t m = body - off < frag ? body - off : frag;
        out[o++] = 0x16; out[o++] = 0x03; out[o++] = 0x01;
        out[o++] = (unsigned char)(m >> 8); out[o++] = (unsigned char)m;
        memcpy(out + o, rec + 5 + off, m);
        o += m;
    }
    return o;
}

static void test_tls(void) {
    unsigned char hello[1200];
    char name[SN_MAX_NAME + 1];
    size_t need;

    size_t n = make_client_hello(hello, "GitHub.COM", 1);
    CHECK(tls(hello, n, name, &need) == SN_OK);
    CHECK(strcmp(name, "github.com") == 0);

    /* every strict prefix needs more data, never reads past len */
    for (size_t k = 0; k < n; k++) {
        sn_result r = tls(hello, k, name, &need);
        CHECK(r == SN_NEED_MORE);
        if (k >= 5) {
            CHECK(need == n);
        }
    }

    n = make_client_hello(hello, "", 1);
    CHECK(tls(hello, n, name, &need) == SN_OK);
    CHECK(name[0] == 0);

    n = make_client_hello(hello, "bad name.com", 0);
    CHECK(tls(hello, n, name, &need) == SN_MALFORMED);

    const unsigned char http[] = "GET / HTTP/1.1\r\n";
    CHECK(tls(http, sizeof(http) - 1, name, &need) == SN_NOT_MATCH);

    /* review: ClientHello split across TLS records must still yield the SNI */
    {
        unsigned char split[2000];
        n = make_client_hello(hello, "denied.example", 1);
        for (size_t frag = 1; frag <= 64; frag *= 2) {
            size_t m = fragment(hello, n, frag, split);
            CHECK(tls(split, m, name, &need) == SN_OK && strcmp(name, "denied.example") == 0);
            CHECK(tls(split, m - 1, name, &need) == SN_NEED_MORE && need == m);
        }
        /* a non-handshake record in the middle is malformed */
        size_t m = fragment(hello, n, 16, split);
        split[21] = 0x17;
        CHECK(tls(split, m, name, &need) == SN_MALFORMED);
        /* a handshake claiming 16 KB needs more bytes than the driver inspects */
        n = make_client_hello(hello, "x.example", 0);
        hello[6] = 0x00; hello[7] = 0x40; hello[8] = 0x00; /* hs length 16384 */
        CHECK(tls(hello, n, name, &need) == SN_NEED_MORE && need == n + 5); /* next record header */
    }

    /* record length lies about the content */
    n = make_client_hello(hello, "a.example", 0);
    hello[3] = 0x7f;
    hello[4] = 0xff;
    CHECK(tls(hello, n, name, &need) == SN_MALFORMED);
}

static sn_result req(const char *s, sn_http_request *r) {
    return sn_parse_http_request((const unsigned char *)s, strlen(s), 8192, r);
}

static void test_http(void) {
    sn_http_request r;

    CHECK(req("CONNECT Registry.NPMJS.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n\r\n", &r) == SN_OK);
    CHECK(r.kind == SN_HTTP_CONNECT && strcmp(r.host, "registry.npmjs.org") == 0 && r.port == 443);

    CHECK(req("CONNECT [2001:db8::1]:8443 HTTP/1.1\r\n\r\n", &r) == SN_OK);
    CHECK(r.kind == SN_HTTP_CONNECT && strcmp(r.host, "2001:db8::1") == 0 && r.port == 8443);

    CHECK(req("CONNECT example.com HTTP/1.1\r\n\r\n", &r) == SN_MALFORMED); /* port required */
    CHECK(req("CONNECT user@evil.com:443 HTTP/1.1\r\n\r\n", &r) == SN_MALFORMED);

    CHECK(req("GET http://pypi.org/simple/ HTTP/1.1\r\nHost: other.example\r\n\r\n", &r) == SN_OK);
    CHECK(r.kind == SN_HTTP_ABSOLUTE && strcmp(r.host, "pypi.org") == 0 && r.port == 80);
    CHECK(r.has_header_host && strcmp(r.header_host, "other.example") == 0);
    CHECK(req("GET https://allowed.example/x HTTP/1.1\r\n\r\n", &r) == SN_OK && r.port == 443);
    CHECK(!r.has_header_host && r.header_host[0] == 0);
    /* absolute-form to an IP naming another site in Host (denylist checks both) */
    CHECK(req("GET http://142.250.1.1/ HTTP/1.1\r\nHost: WWW.Google.com:80\r\n\r\n", &r) == SN_OK);
    CHECK(strcmp(r.host, "142.250.1.1") == 0 && r.has_header_host && strcmp(r.header_host, "www.google.com") == 0);
    /* an unparseable Host on a proxy request is ignored, not fatal */
    CHECK(req("GET http://a.example/ HTTP/1.1\r\nHost: bad host\r\n\r\n", &r) == SN_OK && !r.has_header_host);
    CHECK(req("CONNECT 1.2.3.4:443 HTTP/1.1\r\nHost: denied.example:443\r\n\r\n", &r) == SN_OK);
    CHECK(r.kind == SN_HTTP_CONNECT && r.has_header_host && strcmp(r.header_host, "denied.example") == 0);
    /* origin-form keeps using host[], never header_host */
    CHECK(req("GET / HTTP/1.1\r\nHost: x.example\r\n\r\n", &r) == SN_OK && !r.has_header_host);
    /* review findings: leading empty line, asterisk-form, authority-form without CONNECT */
    CHECK(req("\r\nGET / HTTP/1.1\r\nHost: denied.example\r\n\r\n", &r) == SN_OK);
    CHECK(r.has_host && strcmp(r.host, "denied.example") == 0 && r.header_len == 42);
    CHECK(req("\r\n", &r) == SN_NEED_MORE);
    CHECK(req("\r\n\x16\x03", &r) == SN_MALFORMED);
    CHECK(req("OPTIONS * HTTP/1.1\r\nHost: denied.example\r\n\r\n", &r) == SN_OK);
    CHECK(r.kind == SN_HTTP_ORIGIN && r.has_host && strcmp(r.host, "denied.example") == 0);
    CHECK(req("GET example.com:80 HTTP/1.1\r\n\r\n", &r) == SN_MALFORMED);

    CHECK(req("GET http://user:pw@evil.com/ HTTP/1.1\r\n\r\n", &r) == SN_MALFORMED);

    CHECK(req("GET /x HTTP/1.1\r\nHost: Example.com.:8080\r\nContent-Length: 12\r\n\r\n", &r) == SN_OK);
    CHECK(r.kind == SN_HTTP_ORIGIN && strcmp(r.host, "example.com") == 0 && r.port == 8080 && r.content_length == 12);

    CHECK(req("POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n", &r) == SN_OK);
    CHECK(r.chunked == 1);
    CHECK(req("POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n", &r) ==
          SN_MALFORMED);
    CHECK(req("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", &r) == SN_MALFORMED);
    CHECK(req("GET / HTTP/1.1\r\nHost : a\r\n\r\n", &r) == SN_MALFORMED);
    CHECK(req("GET / HTTP/1.1\r\nX: a\r\n folded\r\n\r\n", &r) == SN_MALFORMED);
    CHECK(req("GET / HTTP/1.1\nHost: a\n\n", &r) == SN_NEED_MORE || req("GET / HTTP/1.1\nHost: a\n\n", &r) == SN_MALFORMED);

    CHECK(req("GET / HTTP/1.1\r\nHost: a", &r) == SN_NEED_MORE);
    CHECK(req("CONN", &r) == SN_NEED_MORE);
    CHECK(req("\x16\x03\x01", &r) == SN_NOT_MATCH);
    CHECK(req("get / HTTP/1.1\r\n\r\n", &r) == SN_NOT_MATCH);

    CHECK(req("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", &r) == SN_OK);
    CHECK(r.http2_preface == 1);
    CHECK(req("PRI * HTTP/2", &r) == SN_NEED_MORE);

    /* header longer than the limit without an end */
    char big[9000];
    memset(big, 'a', sizeof(big));
    memcpy(big, "GET / HTTP/1.1\r\nX: ", 19);
    CHECK(sn_parse_http_request((const unsigned char *)big, sizeof(big), 8192, &r) == SN_MALFORMED);

    int st;
    CHECK(sn_parse_http_status((const unsigned char *)"HTTP/1.1 200 Connection established\r\n", 38, &st) == SN_OK &&
          st == 200);
    CHECK(sn_parse_http_status((const unsigned char *)"HTTP/1.1 407 Proxy", 18, &st) == SN_OK && st == 407);
    CHECK(sn_parse_http_status((const unsigned char *)"HTTP/1.1 2", 10, &st) == SN_NEED_MORE);
    CHECK(sn_parse_http_status((const unsigned char *)"\x16\x03", 2, &st) == SN_NOT_MATCH);
}

static sn_result chunk(const char *body, size_t split, size_t *used_total) {
    sn_chunk_state cs;
    sn_chunk_init(&cs);
    size_t n = strlen(body), u1 = 0, u2 = 0;
    if (split > n) {
        split = n;
    }
    sn_result r = sn_chunk_consume(&cs, (const unsigned char *)body, split, &u1);
    if (r == SN_NEED_MORE && split < n) {
        r = sn_chunk_consume(&cs, (const unsigned char *)body + split, n - split, &u2);
    }
    *used_total = u1 + u2;
    return r;
}

static void test_chunked(void) {
    const char *b = "4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nX-T: 1\r\n\r\nGET /next HTTP/1.1\r\n";
    size_t end = strlen("4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nX-T: 1\r\n\r\n");
    for (size_t split = 0; split <= end; split++) {
        size_t used;
        CHECK(chunk(b, split, &used) == SN_OK && used == end); /* stops exactly at the next request */
    }
    size_t used;
    CHECK(chunk("0\r\n\r\n", 5, &used) == SN_OK && used == 5);
    CHECK(chunk("4\r\nWiki", 7, &used) == SN_NEED_MORE && used == 7);
    CHECK(chunk("4 \r\nWiki\r\n0\r\n\r\n", 20, &used) == SN_MALFORMED);   /* whitespace */
    CHECK(chunk("4\nWiki\r\n0\r\n\r\n", 20, &used) == SN_MALFORMED);       /* bare LF */
    CHECK(chunk("4\r\nWikiX\r\n0\r\n\r\n", 20, &used) == SN_MALFORMED);   /* wrong size */
    CHECK(chunk("zz\r\n", 4, &used) == SN_MALFORMED);
    CHECK(chunk("1000000000000000\r\n", 18, &used) == SN_MALFORMED);       /* > 15 hex digits */
}

static void test_names(void) {
    CHECK(sn_name_matches("github.com", "GitHub.com"));
    CHECK(sn_name_matches("github.com.", "github.com"));
    CHECK(!sn_name_matches("github.com", "api.github.com"));
    CHECK(sn_name_matches("*.github.com", "api.github.com"));
    CHECK(sn_name_matches("*.github.com", "a.b.github.com"));
    CHECK(!sn_name_matches("*.github.com", "github.com"));
    CHECK(!sn_name_matches("*.github.com", "evilgithub.com"));
    CHECK(!sn_name_matches("*.example.com", "example.com.attacker.test"));
    CHECK(!sn_name_matches("", "a"));
}

/* DNS query for name/qtype with a 0x1234 id; returns its length. */
static size_t make_query(unsigned char *out, const char *name, unsigned qtype, int edns) {
    size_t n = 0;
    unsigned char hdr[12] = {0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, (unsigned char)(edns ? 1 : 0)};
    memcpy(out, hdr, 12);
    n = 12;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        out[n++] = (unsigned char)l;
        memcpy(out + n, p, l);
        n += l;
        p += l;
        if (*p == '.') {
            p++;
        }
    }
    out[n++] = 0;
    out[n++] = (unsigned char)(qtype >> 8);
    out[n++] = (unsigned char)qtype;
    out[n++] = 0;
    out[n++] = 1; /* IN */
    if (edns) {
        unsigned char opt[11] = {0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0};
        memcpy(out + n, opt, sizeof(opt));
        n += sizeof(opt);
    }
    return n;
}

static void test_dns(void) {
    {
        /* a compression pointer in the question (servers accept it): followed, and the
         * question continues after the pointer */
        static const sn_u8 ptrq[] = {0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
                                     0xC0, 0x12, 0, 1, 0, 1, /* name -> offset 18, QTYPE A, QCLASS IN */
                                     3, 'w', 'w', 'w', 6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0};
        char n[SN_MAX_NAME + 1];
        sn_u16 qt;
        sn_size qe;
        CHECK(sn_parse_dns_query(ptrq, sizeof(ptrq), n, &qt, &qe) == SN_OK);
        CHECK(strcmp(n, "www.google.com") == 0 && qt == 1 && qe == 18);
        CHECK(sn_dns_question_compressed(ptrq, qe));
        /* a label, then a pointer to the rest */
        static const sn_u8 mixed[] = {0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
                                      1, 'x', 0xC0, 0x14, 0, 28, 0, 1, 3, 'n', 'i', 'p', 0};
        CHECK(sn_parse_dns_query(mixed, sizeof(mixed), n, &qt, &qe) == SN_OK);
        CHECK(strcmp(n, "x.nip") == 0 && qt == 28 && qe == 20 && sn_dns_question_compressed(mixed, qe));
        /* loops, pointers into the header or past the end */
        static const sn_u8 loop[] = {0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1};
        CHECK(sn_parse_dns_query(loop, sizeof(loop), n, &qt, &qe) == SN_MALFORMED);
        static const sn_u8 hdr[] = {0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x02, 0, 1, 0, 1};
        CHECK(sn_parse_dns_query(hdr, sizeof(hdr), n, &qt, &qe) == SN_MALFORMED);
        static const sn_u8 past[] = {0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x40, 0, 1, 0, 1};
        CHECK(sn_parse_dns_query(past, sizeof(past), n, &qt, &qe) == SN_MALFORMED);
        /* a plain question is not compressed, even with a high byte at its end */
        static const sn_u8 plain[] = {0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 2, 'a', 0xC3, 0, 0, 1, 0, 1};
        CHECK(sn_parse_dns_query(plain, sizeof(plain), n, &qt, &qe) == SN_OK && !sn_dns_question_compressed(plain, qe));
    }

    unsigned char q[600], r[600];
    char name[SN_MAX_NAME + 1];
    sn_u16 qtype;
    sn_size qend;
    size_t n = make_query(q, "Evil.Example.COM", 1, 1);
    CHECK(sn_parse_dns_query(q, n, name, &qtype, &qend) == SN_OK);
    CHECK(strcmp(name, "evil.example.com") == 0 && qtype == 1);
    CHECK(qend == n - 11); /* EDNS OPT record after the question */
    sn_size rl = sn_build_dns_nxdomain(q, qend, r, sizeof(r));
    CHECK(rl == qend);
    CHECK(r[0] == 0x12 && r[1] == 0x34);          /* same id */
    CHECK(r[2] == 0x81 && r[3] == 0x83);          /* QR + RD, RA + NXDOMAIN */
    CHECK(r[5] == 1 && r[7] == 0 && r[9] == 0 && r[11] == 0);
    CHECK(memcmp(r + 12, q + 12, qend - 12) == 0); /* question copied */
    CHECK(sn_build_dns_nxdomain(q, qend, r, qend - 1) == 0);

    n = make_query(q, "a.b", 28, 0);
    for (size_t m = 0; m < n; m++) {
        CHECK(sn_parse_dns_query(q, m, name, &qtype, &qend) == SN_MALFORMED); /* every truncation */
    }
    CHECK(sn_parse_dns_query(q, n, name, &qtype, &qend) == SN_OK && qtype == 28);

    q[2] |= 0x80; /* a response */
    CHECK(sn_parse_dns_query(q, n, name, &qtype, &qend) == SN_NOT_MATCH);
    q[2] = 0x01;
    q[5] = 2; /* two questions */
    CHECK(sn_parse_dns_query(q, n, name, &qtype, &qend) == SN_NOT_MATCH);
    q[5] = 1;
    q[2] = 0x28; /* opcode 5 (UPDATE) */
    CHECK(sn_parse_dns_query(q, n, name, &qtype, &qend) == SN_NOT_MATCH);

    /* a label containing '.' is not rendered as two labels */
    unsigned char dotted[] = {0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 8, 'e', 'v', 'i', 'l', '.', 'c', 'o', 'm', 0, 0, 1, 0, 1};
    CHECK(sn_parse_dns_query(dotted, sizeof(dotted), name, &qtype, &qend) == SN_NOT_MATCH);
    /* compression pointer to itself: a loop */
    unsigned char ptr[] = {0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1};
    CHECK(sn_parse_dns_query(ptr, sizeof(ptr), name, &qtype, &qend) == SN_MALFORMED);
    /* root name */
    unsigned char root[] = {0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1};
    CHECK(sn_parse_dns_query(root, sizeof(root), name, &qtype, &qend) == SN_OK && name[0] == 0);
    /* name over 253 characters */
    unsigned char lng[400] = {0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    size_t o = 12;
    for (int i = 0; i < 5; i++) {
        lng[o++] = 63;
        memset(lng + o, 'a', 63);
        o += 63;
    }
    lng[o++] = 0;
    lng[o++] = 0;
    lng[o++] = 1;
    lng[o++] = 0;
    lng[o++] = 1;
    CHECK(sn_parse_dns_query(lng, o, name, &qtype, &qend) == SN_MALFORMED);
}

static sn_name_entry entry(const char *name, sn_u8 action, sn_u8 flags, sn_u16 port) {
    sn_name_entry e;
    memset(&e, 0, sizeof(e));
    e.port = port;
    e.action = action;
    e.flags = flags;
    e.len = (sn_u16)strlen(name);
    memcpy(e.name, name, e.len);
    return e;
}

static void test_nametab(void) {
    sn_name_entry e[8];
    e[0] = entry("*.evil.com", SN_ACT_BLOCK, 0, 0);
    e[1] = entry("ok.evil.com", SN_ACT_EXEMPT, 0, 0);
    e[2] = entry("watch.com", SN_ACT_AUDIT, 0, 0);
    e[3] = entry("watch.com", SN_ACT_BLOCK, SN_NAME_FLAG_GLOBAL, 0);
    e[4] = entry("github.com", SN_ACT_ALLOW, 0, 443);
    e[5] = entry("*.github.com", SN_ACT_ALLOW, 0, 0);
    e[6] = entry("portonly.com", SN_ACT_BLOCK, 0, 8443);
    e[7] = entry("*.a.b.c", SN_ACT_AUDIT, 0, 0);
    for (int i = 0; i < 8; i++) {
        CHECK(sn_name_entry_valid(&e[i]));
    }
    sn_u32 nb = sn_nametab_buckets(8), bucket[64], next[8];
    CHECK(nb == 16);
    sn_nametab t;
    sn_nametab_build(&t, e, 8, bucket, nb, next);
    CHECK(t.deny == 5);
    sn_name_match m;
    sn_nametab_lookup(&t, "x.evil.com", 0, &m);
    CHECK(m.found && m.action == SN_ACT_BLOCK);
    sn_nametab_lookup(&t, "evil.com", 0, &m); /* wildcard never matches the apex */
    CHECK(!m.found);
    sn_nametab_lookup(&t, "ok.evil.com", 0, &m); /* exempt beats block */
    CHECK(m.found && m.action == SN_ACT_EXEMPT);
    sn_nametab_lookup(&t, "watch.com", 0, &m); /* global block beats audit */
    CHECK(m.found && m.action == SN_ACT_BLOCK && (m.flags & SN_NAME_FLAG_GLOBAL));
    sn_nametab_lookup(&t, "github.com", 443, &m);
    CHECK(m.allow && !m.found);
    sn_nametab_lookup(&t, "github.com", 80, &m);
    CHECK(!m.allow);
    sn_nametab_lookup(&t, "api.github.com", 80, &m);
    CHECK(m.allow);
    sn_nametab_lookup(&t, "portonly.com", 8443, &m);
    CHECK(m.found);
    sn_nametab_lookup(&t, "portonly.com", 0, &m); /* DNS: only any-port entries */
    CHECK(!m.found);
    sn_nametab_lookup(&t, "z.y.a.b.c", 0, &m);
    CHECK(m.found && m.action == SN_ACT_AUDIT);
    sn_nametab_lookup(&t, "a.b.c", 0, &m);
    CHECK(!m.found);
    sn_nametab_lookup(&t, "", 0, &m);
    CHECK(!m.found && !m.allow);

    sn_name_entry bad = entry("Evil.com", SN_ACT_BLOCK, 0, 0);
    CHECK(!sn_name_entry_valid(&bad));
    bad = entry("a.*.com", SN_ACT_BLOCK, 0, 0);
    CHECK(!sn_name_entry_valid(&bad));
    bad = entry("*.", SN_ACT_BLOCK, 0, 0);
    CHECK(!sn_name_entry_valid(&bad));
    bad = entry("a..com", SN_ACT_BLOCK, 0, 0);
    CHECK(!sn_name_entry_valid(&bad));
    bad = entry("evil.com.", SN_ACT_BLOCK, 0, 0);
    CHECK(!sn_name_entry_valid(&bad));
    bad = entry("evil.com", 9, 0, 0);
    CHECK(!sn_name_entry_valid(&bad));

    /* many entries hashing into the same table */
    static sn_name_entry big[2000];
    static sn_u32 bb[4096], bn[2000];
    char buf[64];
    for (int i = 0; i < 2000; i++) {
        snprintf(buf, sizeof(buf), "host%d.example.net", i);
        big[i] = entry(buf, (i % 2) ? SN_ACT_BLOCK : SN_ACT_AUDIT, 0, 0);
    }
    sn_u32 nbb = sn_nametab_buckets(2000);
    CHECK(nbb == 4096);
    sn_nametab_build(&t, big, 2000, bb, nbb, bn);
    int ok = 1;
    for (int i = 0; i < 2000; i++) {
        snprintf(buf, sizeof(buf), "host%d.example.net", i);
        sn_nametab_lookup(&t, buf, 0, &m);
        ok &= m.found && m.action == ((i % 2) ? SN_ACT_BLOCK : SN_ACT_AUDIT);
    }
    CHECK(ok);
    sn_nametab_lookup(&t, "host2000.example.net", 0, &m);
    CHECK(!m.found);
}

/* The driver's earlier linear rule scan, kept as the reference for sn_ruletab. */
static int in_prefix(const sn_u8 *a, const sn_u8 *net, unsigned bits, unsigned maxbits) {
    if (bits > maxbits) {
        bits = maxbits;
    }
    unsigned full = bits / 8, rem = bits % 8;
    if (full && memcmp(a, net, full) != 0) {
        return 0;
    }
    if (rem) {
        sn_u8 m = (sn_u8)(0xFF << (8 - rem));
        if ((a[full] & m) != (net[full] & m)) {
            return 0;
        }
    }
    return 1;
}

static sn_u8 linear_match(const sn_rule_entry *r, int n, sn_u16 fam, const sn_u8 *a, sn_u16 port, sn_u8 proto,
                          int *ip_only) {
    sn_u8 res = 0;
    *ip_only = 0;
    for (int i = 0; i < n; i++) {
        if (r[i].family != fam || (r[i].port && r[i].port != port) || (r[i].proto && r[i].proto != proto) ||
            !in_prefix(a, r[i].addr, r[i].plen, fam == SN_FAMILY_V4 ? 32 : 128)) {
            continue;
        }
        if (r[i].action == SN_RULE_BLOCK) {
            *ip_only = 0;
            return SN_RULE_BLOCK;
        }
        res = SN_RULE_ALLOW;
        if (r[i].flags & SN_RULE_FLAG_IP_ONLY) {
            *ip_only = 1;
        }
    }
    return res;
}

static sn_rule_entry rule4(const char *dotted, int plen, int action, int port, int flags) {
    sn_rule_entry r;
    memset(&r, 0, sizeof(r));
    unsigned a, b, c, d;
    sscanf(dotted, "%u.%u.%u.%u", &a, &b, &c, &d);
    r.family = SN_FAMILY_V4;
    r.addr[0] = (sn_u8)a, r.addr[1] = (sn_u8)b, r.addr[2] = (sn_u8)c, r.addr[3] = (sn_u8)d;
    r.plen = (sn_u8)plen;
    r.action = (sn_u8)action;
    r.port = (sn_u16)port;
    r.flags = (sn_u8)flags;
    return r;
}

static void test_ruletab(void) {
    sn_rule_entry e[6];
    e[0] = rule4("10.0.0.0", 8, SN_RULE_ALLOW, 0, SN_RULE_FLAG_IP_ONLY);
    e[1] = rule4("10.1.2.3", 32, SN_RULE_BLOCK, 0, 0);
    e[2] = rule4("140.82.112.4", 32, SN_RULE_ALLOW, 443, 0);
    e[3] = rule4("1.2.3.99", 24, SN_RULE_ALLOW, 0, 0); /* host bits are ignored */
    e[4] = rule4("0.0.0.0", 0, SN_RULE_ALLOW, 53, SN_RULE_FLAG_IP_ONLY);
    e[5] = rule4("9.9.9.9", 33, SN_RULE_ALLOW, 0, 0);
    for (int i = 0; i < 5; i++) {
        CHECK(sn_rule_entry_valid(&e[i]));
    }
    CHECK(!sn_rule_entry_valid(&e[5])); /* /33 */
    sn_rule_group g[SN_RULE_MAX_GROUPS];
    sn_ruletab t;
    sn_ruletab_build(&t, e, 5, g);
    int ipo;
    sn_u8 a[16] = {10, 9, 9, 9};
    CHECK(sn_ruletab_lookup(&t, SN_FAMILY_V4, a, 80, 6, &ipo) == SN_RULE_ALLOW && ipo);
    sn_u8 b[16] = {10, 1, 2, 3};
    CHECK(sn_ruletab_lookup(&t, SN_FAMILY_V4, b, 80, 6, &ipo) == SN_RULE_BLOCK && !ipo); /* block wins */
    sn_u8 c[16] = {140, 82, 112, 4};
    CHECK(sn_ruletab_lookup(&t, SN_FAMILY_V4, c, 443, 6, &ipo) == SN_RULE_ALLOW && !ipo);
    CHECK(sn_ruletab_lookup(&t, SN_FAMILY_V4, c, 80, 6, &ipo) == 0);
    sn_u8 d[16] = {1, 2, 3, 200};
    CHECK(sn_ruletab_lookup(&t, SN_FAMILY_V4, d, 80, 6, &ipo) == SN_RULE_ALLOW);
    sn_u8 x[16] = {8, 8, 8, 8};
    CHECK(sn_ruletab_lookup(&t, SN_FAMILY_V4, x, 53, 17, &ipo) == SN_RULE_ALLOW && ipo); /* /0 */
    CHECK(sn_ruletab_lookup(&t, SN_FAMILY_V6, x, 53, 17, &ipo) == 0); /* other family */
    sn_ruletab_build(&t, e, 0, g);
    CHECK(sn_ruletab_lookup(&t, SN_FAMILY_V4, a, 80, 6, &ipo) == 0);

    /* random rules and addresses: same verdict as the linear scan */
    static sn_rule_entry r[3000], sorted[3000];
    unsigned seed = 7;
#define RND() (seed = seed * 1103515245u + 12345u, (seed >> 8))
    for (int round = 0; round < 40; round++) {
        int n = (int)(RND() % 3000);
        for (int i = 0; i < n; i++) {
            memset(&r[i], 0, sizeof(r[i]));
            r[i].family = RND() % 3 ? SN_FAMILY_V4 : SN_FAMILY_V6;
            int max = r[i].family == SN_FAMILY_V4 ? 32 : 128;
            int pick = (int)(RND() % 6);
            r[i].plen = (sn_u8)(pick == 0 ? 0 : pick < 3 ? max : (int)(RND() % (max + 1)));
            for (int k = 0; k < 16; k++) {
                r[i].addr[k] = (sn_u8)(k < 2 ? RND() % 4 : RND()); /* few distinct top bytes: overlaps */
            }
            r[i].action = RND() % 5 ? SN_RULE_ALLOW : SN_RULE_BLOCK;
            r[i].port = (sn_u16)(RND() % 3 ? 0 : 443);
            r[i].proto = (sn_u8)(RND() % 4 ? 0 : 6);
            r[i].flags = (sn_u8)(RND() % 2);
            CHECK(sn_rule_entry_valid(&r[i]));
        }
        memcpy(sorted, r, sizeof(r[0]) * (size_t)n);
        sn_ruletab_build(&t, sorted, (sn_u32)n, g);
        for (int q = 0; q < 2000; q++) {
            sn_u8 addr[16];
            sn_u16 fam = RND() % 3 ? SN_FAMILY_V4 : SN_FAMILY_V6;
            if (n && q % 2) {
                memcpy(addr, r[RND() % n].addr, 16); /* often inside a rule */
                addr[15] ^= (sn_u8)(RND() % 2);
            } else {
                for (int k = 0; k < 16; k++) {
                    addr[k] = (sn_u8)(k < 2 ? RND() % 4 : RND());
                }
            }
            sn_u16 port = (sn_u16)(RND() % 2 ? 443 : 80);
            sn_u8 proto = (sn_u8)(RND() % 2 ? 6 : 17);
            int i1, i2;
            sn_u8 want = linear_match(r, n, fam, addr, port, proto, &i1);
            sn_u8 got = sn_ruletab_lookup(&t, fam, addr, port, proto, &i2);
            if (want != got || i1 != i2) {
                CHECK(want == got && i1 == i2);
                round = 40;
                break;
            }
        }
    }
#undef RND
}

int main(void) {
    test_tls();
    test_http();
    test_chunked();
    test_names();
    test_dns();
    test_nametab();
    test_ruletab();
    if (failures) {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    printf("snparse tests: PASS\n");
    return 0;
}
