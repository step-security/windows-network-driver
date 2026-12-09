/*
 * Fuzz harness for snparse.c.
 *
 * With libFuzzer (clang -fsanitize=fuzzer) LLVMFuzzerTestOneInput is the
 * entry point. Without it, -DSN_STANDALONE_FUZZ builds a small mutation loop
 * so the harness also runs where libFuzzer is not available (Apple clang,
 * MSVC). Both run under AddressSanitizer/UBSan in CI.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../snparse.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char name[SN_MAX_NAME + 1];
    size_t need;
    sn_http_request req;
    int status;

    /* Copy into an exact-size heap buffer so ASan catches any over-read. */
    uint8_t *buf = (uint8_t *)malloc(size ? size : 1);
    if (!buf) {
        return 0;
    }
    memcpy(buf, data, size);

    sn_result r = sn_parse_tls_sni(buf, size, name, &need);
    if (r == SN_OK && strlen(name) > SN_MAX_NAME) {
        abort();
    }
    if (r == SN_NEED_MORE && need <= size) {
        abort(); /* must ask for more than it has */
    }
    memcpy(buf, data, size); /* the TLS parser edits in place */
    {
        sn_chunk_state cs;
        sn_size used = 0, total = 0;
        sn_chunk_init(&cs);
        size_t half = size / 3;
        r = sn_chunk_consume(&cs, buf, half, &used);
        total += used;
        if (used > half) {
            abort();
        }
        if (r == SN_NEED_MORE) {
            r = sn_chunk_consume(&cs, buf + half, size - half, &used);
            total += used;
        }
        if (total > size) {
            abort();
        }
    }
    {
        sn_u16 qtype;
        sn_size qend;
        uint8_t out[600];
        r = sn_parse_dns_query(buf, size, name, &qtype, &qend);
        if (r == SN_OK) {
            if (strlen(name) > 253 || qend > size) {
                abort();
            }
            sn_size rl = sn_build_dns_nxdomain(buf, qend, out, sizeof(out));
            if (rl != 0 && (rl != qend || rl > sizeof(out))) {
                abort();
            }
        }
        /* name table over entries carved from the input */
        sn_name_entry e[4];
        sn_u32 bucket[16], next[4];
        sn_u32 n = 0;
        for (size_t off = 0; off + 6 <= size && n < 4; off += 40) {
            memset(&e[n], 0, sizeof(e[n]));
            size_t l = size - off - 6 < 30 ? size - off - 6 : 30;
            e[n].action = (sn_u8)(buf[off] % 4);
            e[n].flags = (sn_u8)(buf[off + 1] & 1);
            e[n].port = (sn_u16)(buf[off + 2] % 3 == 0 ? 0 : 443);
            memcpy(e[n].name, buf + off + 6, l);
            e[n].name[l] = 0;
            e[n].len = (sn_u16)strlen(e[n].name);
            if (sn_name_entry_valid(&e[n])) {
                n++;
            }
        }
        sn_nametab t;
        sn_nametab_build(&t, e, n, bucket, 16, next);
        sn_name_match m;
        if (r == SN_OK) {
            sn_nametab_lookup(&t, name, 0, &m);
        }
        for (sn_u32 i = 0; i < n; i++) {
            sn_nametab_lookup(&t, e[i].name[0] == '*' ? e[i].name + 2 : e[i].name, e[i].port, &m);
            if (e[i].name[0] != '*' && e[i].action != SN_ACT_ALLOW && !m.found) {
                abort(); /* every non-wildcard deny entry must find itself */
            }
        }
    }
    /* IP rules carved from the input: the index must agree with a direct check of
     * each rule against its own address (that rule, or a block, must match) */
    if (size >= 24) {
        sn_rule_entry re[8];
        sn_rule_group rg[SN_RULE_MAX_GROUPS];
        sn_u32 rn = 0;
        for (size_t off = 0; off + 24 <= size && rn < 8; off += 24) {
            memcpy(&re[rn], buf + off, 24);
            re[rn].family = buf[off] & 1 ? SN_FAMILY_V6 : SN_FAMILY_V4;
            if (sn_rule_entry_valid(&re[rn])) {
                rn++;
            }
        }
        sn_ruletab rt;
        sn_ruletab_build(&rt, re, rn, rg);
        for (sn_u32 i = 0; i < rn; i++) {
            int ipo;
            sn_u8 v = sn_ruletab_lookup(&rt, re[i].family, re[i].addr, re[i].port ? re[i].port : 1,
                                        re[i].proto ? re[i].proto : 6, &ipo);
            if (v == 0 || (re[i].action == SN_RULE_BLOCK && v != SN_RULE_BLOCK)) {
                abort();
            }
        }
    }
    r = sn_parse_http_request(buf, size, 8192, &req);
    if (r == SN_OK) {
        if (strlen(req.host) > SN_MAX_NAME || req.header_len > size) {
            abort();
        }
        (void)sn_name_matches("*.example.com", req.host);
    }
    (void)sn_parse_http_status(buf, size, &status);

    if (size > 1) {
        /* split the input in two NUL-terminated strings for the name matcher */
        size_t half = size / 2;
        char a[300], b[300];
        size_t al = half < 299 ? half : 299, bl = (size - half) < 299 ? (size - half) : 299;
        memcpy(a, buf, al);
        a[al] = 0;
        memcpy(b, buf + half, bl);
        b[bl] = 0;
        (void)sn_name_matches(a, b);
    }
    free(buf);
    return 0;
}

#ifdef SN_STANDALONE_FUZZ
static const char *seeds[] = {
    "CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n\r\n",
    "GET http://pypi.org/simple/ HTTP/1.1\r\nHost: pypi.org\r\n\r\n",
    "POST /x HTTP/1.1\r\nHost: a.example\r\nContent-Length: 4\r\n\r\nabcd",
    "HTTP/1.1 200 Connection established\r\n\r\n",
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
    "4\r\nWiki\r\n5;e=1\r\npedia\r\n0\r\nT: 1\r\n\r\n",
};

int main(int argc, char **argv) {
    unsigned long iters = argc > 1 ? strtoul(argv[1], NULL, 10) : 2000000UL;
    unsigned int seed = argc > 2 ? (unsigned int)strtoul(argv[2], NULL, 10) : 1234u;
    srand(seed);
    uint8_t buf[2048];
    /* a TLS hello seed */
    static const uint8_t hello_hdr[] = {0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x00, 0x3c, 0x03, 0x03};
    for (unsigned long i = 0; i < iters; i++) {
        size_t n;
        int pick = rand() % 8;
        if (pick < 6) {
            n = strlen(seeds[pick]);
            memcpy(buf, seeds[pick], n);
        } else if (pick == 6) {
            n = sizeof(hello_hdr) + 64;
            memcpy(buf, hello_hdr, sizeof(hello_hdr));
            for (size_t k = sizeof(hello_hdr); k < n; k++) {
                buf[k] = (uint8_t)rand();
            }
        } else {
            n = (size_t)(rand() % (int)sizeof(buf));
            for (size_t k = 0; k < n; k++) {
                buf[k] = (uint8_t)rand();
            }
        }
        int muts = rand() % 8;
        for (int m = 0; m < muts && n > 0; m++) {
            size_t at = (size_t)rand() % n;
            switch (rand() % 4) {
            case 0:
                buf[at] = (uint8_t)rand();
                break;
            case 1:
                buf[at] ^= (uint8_t)(1u << (rand() % 8));
                break;
            case 2:
                n = at; /* truncate */
                break;
            default:
                if (n + 1 < sizeof(buf)) {
                    memmove(buf + at + 1, buf + at, n - at);
                    buf[at] = (uint8_t)"\r\n: @[]."[rand() % 8];
                    n++;
                }
            }
        }
        LLVMFuzzerTestOneInput(buf, n);
    }
    printf("snparse fuzz: %lu iterations, no crash\n", iters);
    return 0;
}
#endif
