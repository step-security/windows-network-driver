/*
 * snparse.h - bounded parsers used by the StepSecurity WFP callout driver.
 *
 * This file and snparse.c have no kernel or C runtime dependencies, so the
 * exact same code is compiled into the driver and into the user-mode unit
 * tests / fuzzer (driver/stepnet/tests). Every function only reads inside
 * [buf, buf+len) and never allocates.
 */
#ifndef STEPNET_SNPARSE_H
#define STEPNET_SNPARSE_H

#ifdef _KERNEL_MODE
#include <ntdef.h>
typedef UCHAR sn_u8;
typedef USHORT sn_u16;
typedef ULONG sn_u32;
typedef ULONGLONG sn_u64;
typedef SIZE_T sn_size;
#else
#include <stddef.h>
#include <stdint.h>
typedef uint8_t sn_u8;
typedef uint16_t sn_u16;
typedef uint32_t sn_u32;
typedef uint64_t sn_u64;
typedef size_t sn_size;
#endif

#define SN_MAX_NAME 255 /* DNS names are at most 253 characters */

typedef enum _sn_result {
    SN_OK = 0,        /* parsed */
    SN_NEED_MORE = 1, /* the bytes so far are a valid prefix; more are needed */
    SN_NOT_MATCH = 2, /* not this protocol (e.g. not a TLS handshake) */
    SN_MALFORMED = 3  /* looks like this protocol but violates it or our limits */
} sn_result;

/*
 * TLS ClientHello. On SN_OK, name holds the server_name (SNI) host name,
 * lower-cased, or "" when the hello carries no SNI. On SN_NEED_MORE, *need
 * is the total number of bytes required (record header + record length).
 */
/*
 * Reads the SNI host name from the ClientHello at the start of buf.
 * The handshake may be split across several TLS records (RFC 8446 5.1); the
 * records are joined IN PLACE, so buf is modified. On SN_NEED_MORE, *need is
 * the total stream length required. SN_OK with name[0] == 0 = no SNI.
 */
sn_result sn_parse_tls_sni(sn_u8 *buf, sn_size len, char name[SN_MAX_NAME + 1], sn_size *need);

typedef enum _sn_http_kind {
    SN_HTTP_ORIGIN = 0,   /* GET /path HTTP/1.1 (target from Host:) */
    SN_HTTP_ABSOLUTE = 1, /* GET http://host/path HTTP/1.1 (proxy form) */
    SN_HTTP_CONNECT = 2,  /* CONNECT host:port HTTP/1.1 */
    SN_HTTP_OTHER = 3     /* OPTIONS * / unsupported request-target */
} sn_http_kind;

typedef struct _sn_http_request {
    sn_http_kind kind;
    char host[SN_MAX_NAME + 1]; /* lower-cased, no trailing dot, IPv6 without [] */
    sn_u16 port;                /* explicit port, or 0 when none was given */
    int has_host;               /* host[] is set */
    sn_size header_len;         /* bytes up to and including the blank line */
    sn_u64 content_length;      /* body bytes after the header */
    int chunked;                /* Transfer-Encoding: chunked (body length unknown) */
    int http2_preface;          /* "PRI * HTTP/2.0" connection preface */
    /* CONNECT / absolute-form: the Host header's name when it parses (a proxy routes by
     * the request line, but the origin server sees this one) */
    char header_host[SN_MAX_NAME + 1];
    int has_header_host;
} sn_http_request;

/*
 * One HTTP/1.x request head. Returns SN_NEED_MORE until the blank line that
 * ends the header has arrived (up to max_header bytes, after that
 * SN_MALFORMED). For CONNECT and absolute-form the target comes from the
 * request line; for origin-form from the Host header.
 */
sn_result sn_parse_http_request(const sn_u8 *buf, sn_size len, sn_size max_header, sn_http_request *req);

/* HTTP/1.x status line ("HTTP/1.1 200 Connection established"). */
sn_result sn_parse_http_status(const sn_u8 *buf, sn_size len, int *status);

/*
 * Policy name match. pattern is "example.com" (exact) or "*.example.com"
 * (one or more labels in front of example.com; never example.com itself).
 * Both sides are compared case-insensitively; a trailing dot is ignored.
 */
/*
 * Incremental HTTP/1.1 chunked body framing (RFC 9112 7.1). Feed body bytes
 * as they arrive; *used reports how many were consumed. SN_OK = the body
 * (last chunk + trailers + final CRLF) ended inside this call; SN_NEED_MORE =
 * all bytes consumed, body continues; SN_MALFORMED = invalid framing.
 */
typedef struct _sn_chunk_state {
    int st;
    sn_u64 remaining;
    sn_u32 digits;
    sn_u32 linelen;
    sn_u32 trailer_total;
} sn_chunk_state;

void sn_chunk_init(sn_chunk_state *cs);
sn_result sn_chunk_consume(sn_chunk_state *cs, const sn_u8 *buf, sn_size len, sn_size *used);
/* Chunk payload bytes that can be passed without looking at them (0 outside chunk data). */
sn_u64 sn_chunk_data_left(const sn_chunk_state *cs);
/* Marks n (<= sn_chunk_data_left) payload bytes as passed. */
void sn_chunk_skip(sn_chunk_state *cs, sn_u64 n);

int sn_name_matches(const char *pattern, const char *name);

/* Copies src (up to SN_MAX_NAME) lower-cased, dropping one trailing dot. */
void sn_normalize_name(const char *src, sn_size srclen, char dst[SN_MAX_NAME + 1]);

/* ------------------------------------------------------------------ DNS -- */

/*
 * A standard DNS query (QR=0, OPCODE=0, QDCOUNT=1) at the start of msg (the
 * UDP payload, or a TCP message without its 2-byte length). On SN_OK, name is
 * the question name lower-cased without the trailing dot ("" for the root),
 * *qtype the question type and *question_end the offset just past the
 * question. Compression pointers in the question are followed (bounded).
 * SN_NOT_MATCH: a response, another opcode, several questions, or a
 * label we will not render as text (a '.' or NUL inside a label). SN_MALFORMED:
 * truncated or over the limits.
 */
sn_result sn_parse_dns_query(const sn_u8 *msg, sn_size len, char name[SN_MAX_NAME + 1], sn_u16 *qtype,
                             sn_size *question_end);

/*
 * Writes an NXDOMAIN answer to the query (header + question copied, QR=1,
 * RA=1, RCODE=3, no records) into out. Returns its length, or 0 if out is too
 * small. question_end comes from sn_parse_dns_query.
 */
sn_size sn_build_dns_nxdomain(const sn_u8 *query, sn_size question_end, sn_u8 *out, sn_size cap);

/*
 * Whether the question name (as parsed by sn_parse_dns_query) ends in a compression
 * pointer. Such a question cannot be answered by copying it (the pointer would point
 * past the copied bytes), so a blocked one is dropped instead of answered.
 */
int sn_dns_question_compressed(const sn_u8 *msg, sn_size question_end);

/* ----------------------------------------------------------- name table -- */

/* actions (same values as STEPNET_NAME_*) */
#define SN_ACT_ALLOW 0  /* allowlist name */
#define SN_ACT_BLOCK 1
#define SN_ACT_AUDIT 2
#define SN_ACT_EXEMPT 3
#define SN_NAME_FLAG_GLOBAL 0x1 /* from the global blocklist */

/* Same layout as STEPNET_NAME (checked in stepnet.c). */
typedef struct _sn_name_entry {
    sn_u16 port;  /* 0 = any */
    sn_u8 action; /* SN_ACT_* */
    sn_u8 flags;  /* SN_NAME_FLAG_* */
    sn_u16 len;   /* bytes in name, without NUL */
    sn_u16 reserved;
    char name[SN_MAX_NAME + 1]; /* "example.com" or "*.example.com", lower case, no trailing dot */
} sn_name_entry;

typedef struct _sn_nametab {
    const sn_name_entry *e;
    sn_u32 n;
    sn_u32 *bucket; /* nbuckets heads: entry index + 1, 0 = empty */
    sn_u32 *next;   /* n chain links: entry index + 1, 0 = end */
    sn_u32 mask;    /* nbuckets - 1 */
    sn_u32 deny;    /* entries with action BLOCK or AUDIT */
} sn_nametab;

/* Number of buckets to allocate for n entries (power of two, >= 2n, >= 16). */
sn_u32 sn_nametab_buckets(sn_u32 n);

/* Entry is well formed: len matches, lower-case host characters, '*.' only as a prefix, known action/flags. */
int sn_name_entry_valid(const sn_name_entry *e);

/* Builds the index over valid entries (the caller validated them). */
void sn_nametab_build(sn_nametab *t, const sn_name_entry *e, sn_u32 n, sn_u32 *bucket, sn_u32 nbuckets, sn_u32 *next);

typedef struct _sn_name_match {
    int allow;    /* an ALLOW entry matched */
    sn_u8 action; /* strongest of EXEMPT > BLOCK(global) > BLOCK > AUDIT; SN_ACT_ALLOW (0) when none */
    sn_u8 flags;  /* flags of that entry */
    int found;    /* action is set */
} sn_name_match;

/*
 * Looks a normalized name up. An entry matches when its name is the name
 * itself or "*." + one of its proper suffixes, and its port is 0 or equals
 * port. port 0 (DNS) matches only port-0 entries.
 */
void sn_nametab_lookup(const sn_nametab *t, const char *name, sn_u16 port, sn_name_match *m);

/* ------------------------------------------------------------ IP rules ---- */

#define SN_FAMILY_V4 2
#define SN_FAMILY_V6 23
#define SN_RULE_ALLOW 1
#define SN_RULE_BLOCK 2
#define SN_RULE_FLAG_IP_ONLY 0x1
/* distinct (family, prefix length) groups: 0..32 for IPv4, 0..128 for IPv6 */
#define SN_RULE_MAX_GROUPS (33 + 129)

/* Same layout as STEPNET_RULE (checked in stepnet.c). */
typedef struct _sn_rule_entry {
    sn_u16 family; /* SN_FAMILY_* */
    sn_u8 plen;    /* prefix length */
    sn_u8 action;  /* SN_RULE_ALLOW / SN_RULE_BLOCK */
    sn_u16 port;   /* 0 = any */
    sn_u8 proto;   /* 0 = any */
    sn_u8 flags;   /* SN_RULE_FLAG_* */
    sn_u8 addr[16];
} sn_rule_entry;

typedef struct _sn_rule_group {
    sn_u16 family;
    sn_u8 plen;
    sn_u8 reserved;
    sn_u32 start, end; /* [start, end) in the sorted entries */
} sn_rule_group;

/*
 * The IP rules, sorted by (family, prefix length, address) so a lookup is one
 * binary search per prefix length in use: cost grows with the log of the rule
 * count, not with the count (a policy change scans every flow with it).
 */
typedef struct _sn_ruletab {
    const sn_rule_entry *e;
    sn_u32 n;
    const sn_rule_group *g;
    sn_u32 ngroups;
} sn_ruletab;

/* Rule is well formed: known family and action, prefix length within the family, known flags. */
int sn_rule_entry_valid(const sn_rule_entry *r);

/* Sorts e in place (clearing address bits past the prefix) and fills groups
 * (SN_RULE_MAX_GROUPS entries). The caller validated the entries. */
void sn_ruletab_build(sn_ruletab *t, sn_rule_entry *e, sn_u32 n, sn_rule_group *groups);

/*
 * Matches (family, addr, port, proto): SN_RULE_BLOCK if any block rule matches,
 * else SN_RULE_ALLOW if an allow rule does, else 0. *ip_only is set when a
 * matching allow rule carries SN_RULE_FLAG_IP_ONLY (always 0 for a block).
 */
sn_u8 sn_ruletab_lookup(const sn_ruletab *t, sn_u16 family, const sn_u8 *addr, sn_u16 port, sn_u8 proto,
                        int *ip_only);

#endif
