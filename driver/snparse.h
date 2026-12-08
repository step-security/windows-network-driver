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

#endif
