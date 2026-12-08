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
    CHECK(req("GET https://allowed.example/x HTTP/1.1\r\n\r\n", &r) == SN_OK && r.port == 443);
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

int main(void) {
    test_tls();
    test_http();
    test_chunked();
    test_names();
    if (failures) {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    printf("snparse tests: PASS\n");
    return 0;
}
