/*
 * stepnet_shared.h - the contract between stepnet.sys and user-mode clients.
 *
 * The Go client (stepnet/protocol.go) mirrors these layouts byte for byte.
 * Any change here must bump STEPNET_PROTOCOL_VERSION and update protocol.go.
 *
 * All structures are naturally aligned with explicit sizes (static asserts in
 * stepnet.c and protocol_test.go). Addresses are network byte order; IPv4
 * uses the first 4 bytes of Addr.
 */
#ifndef STEPNET_SHARED_H
#define STEPNET_SHARED_H

#define STEPNET_PROTOCOL_VERSION 4

#define STEPNET_NT_DEVICE_NAME L"\\Device\\StepNet"
#define STEPNET_DOS_DEVICE_NAME L"\\DosDevices\\StepNet"
/* user mode opens \\.\StepNet */

#define STEPNET_DEVICE_TYPE 0x8053
#define STEPNET_CTL(fn) CTL_CODE(STEPNET_DEVICE_TYPE, 0x800 + (fn), METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_STEPNET_GET_VERSION STEPNET_CTL(0) /* out: UINT32 protocol version */
#define IOCTL_STEPNET_SET_CONFIG STEPNET_CTL(1)  /* in: STEPNET_CONFIG */
#define IOCTL_STEPNET_RESET STEPNET_CTL(2)       /* clears rules, names, proxies; mode = OBSERVE */
#define IOCTL_STEPNET_ADD_RULES STEPNET_CTL(3)   /* in: STEPNET_RULE[] (appended) */
#define IOCTL_STEPNET_SET_NAMES STEPNET_CTL(4)   /* in: STEPNET_NAME[] (replaces) */
#define IOCTL_STEPNET_SET_PROXIES STEPNET_CTL(5) /* in: STEPNET_PROXY[] (replaces) */
#define IOCTL_STEPNET_HEARTBEAT STEPNET_CTL(6)   /* renews the lease */
#define IOCTL_STEPNET_READ_EVENTS STEPNET_CTL(7) /* out: STEPNET_EVENT[] (as many as fit) */
#define IOCTL_STEPNET_GET_STATS STEPNET_CTL(8)   /* out: STEPNET_STATS */
#define IOCTL_STEPNET_SET_RULES STEPNET_CTL(9)   /* in: STEPNET_RULE[] (replaces, atomically) */
#define IOCTL_STEPNET_REAUTHORIZE STEPNET_CTL(10) /* asks Windows to re-check open connections against
                                                     the current policy (call after a policy change) */
#define IOCTL_STEPNET_APPLY_POLICY STEPNET_CTL(11) /* in: STEPNET_POLICY + its arrays. All parts take effect
                                                      together, or (any error) none does: the policy in
                                                      force before the call stays in force. */

/* STEPNET_POLICY.Parts: what the call replaces; the rest is kept */
#define STEPNET_APPLY_CONFIG 0x1       /* Config */
#define STEPNET_APPLY_RULES 0x2        /* the rules, replaced by the ones sent (none = no rules) */
#define STEPNET_APPLY_RULES_APPEND 0x4 /* the rules sent are added to the ones held (not with RULES) */
#define STEPNET_APPLY_NAMES 0x8        /* the names, replaced */
#define STEPNET_APPLY_PROXIES 0x10     /* the proxies, replaced */

/* STEPNET_CONFIG.Mode */
#define STEPNET_MODE_OBSERVE 0   /* report only, never block */
#define STEPNET_MODE_ALLOWLIST 1 /* block unless an allow rule / name matches */
#define STEPNET_MODE_DENYLIST 2  /* allow unless a block rule or a BLOCK name matches; names that
                                    cannot be read are allowed (the firewall's mode) */

/* STEPNET_CONFIG.Flags */
#define STEPNET_FLAG_CHECK_NAMES 0x1 /* read TLS SNI / HTTP Host on 443/80: enforced in allowlist, reported in observe */
#define STEPNET_FLAG_INSPECT_DNS 0x2 /* denylist: read outbound DNS queries (UDP and TCP 53); a BLOCK name
                                        gets an NXDOMAIN answer from the driver, others pass untouched */
#define STEPNET_FLAG_MATCH_EVENTS_ONLY 0x4 /* report only blocks and BLOCK/AUDIT name matches */

#define STEPNET_FAMILY_V4 2   /* AF_INET */
#define STEPNET_FAMILY_V6 23  /* AF_INET6 */

#define STEPNET_RULE_ALLOW 1
#define STEPNET_RULE_BLOCK 2

/* STEPNET_RULE.Flags */
#define STEPNET_RULE_FLAG_IP_ONLY 0x1 /* explicit IP/CIDR rule: no name needed. Without it (an address
                                         learned by resolving an allowed name) 443/80 flows must carry
                                         an allowed name when CHECK_NAMES is on. */

#define STEPNET_MAX_RULES 16384
#define STEPNET_MAX_NAMES 65536
#define STEPNET_MAX_PROXIES 16
#define STEPNET_NAME_LEN 256
#define STEPNET_PATH_CHARS 128

#pragma pack(push, 8)

typedef struct _STEPNET_CONFIG {
    UINT32 Version;  /* STEPNET_PROTOCOL_VERSION */
    UINT32 Mode;     /* STEPNET_MODE_* */
    UINT32 Flags;    /* STEPNET_FLAG_* */
    UINT32 LeaseMs;  /* 0 = no lease; else enforcement pauses (fail open) if no heartbeat for LeaseMs */
    UINT64 AgentPid; /* the client's own process: always allowed, never inspected */
} STEPNET_CONFIG;    /* 24 bytes */

typedef struct _STEPNET_RULE {
    UINT16 Family;    /* STEPNET_FAMILY_* */
    UINT8 PrefixLen;  /* 32 / 128 for a host, less for a range */
    UINT8 Action;     /* STEPNET_RULE_* */
    UINT16 Port;      /* remote port, 0 = any */
    UINT8 Protocol;   /* 6 TCP, 17 UDP, 0 = any */
    UINT8 Flags;      /* STEPNET_RULE_FLAG_* */
    UINT8 Addr[16];
} STEPNET_RULE;       /* 24 bytes */

/* STEPNET_NAME.Action */
#define STEPNET_NAME_ALLOW 0  /* allowlist mode: an allowed name */
#define STEPNET_NAME_BLOCK 1  /* denylist mode: blocked */
#define STEPNET_NAME_AUDIT 2  /* denylist mode: allowed, reported */
#define STEPNET_NAME_EXEMPT 3 /* denylist mode: never blocked (wins over BLOCK) */
/* STEPNET_NAME.Flags */
#define STEPNET_NAME_FLAG_GLOBAL 0x1 /* from the global blocklist (wins over a tenant AUDIT; reported apart) */

typedef struct _STEPNET_NAME {
    UINT16 Port;                    /* remote port, 0 = any (DNS matches only Port 0) */
    UINT8 Action;                   /* STEPNET_NAME_* */
    UINT8 Flags;                    /* STEPNET_NAME_FLAG_* */
    UINT16 Len;                     /* bytes in Name, without NUL */
    UINT16 Reserved;                /* 0 */
    CHAR Name[STEPNET_NAME_LEN];    /* "example.com" or "*.example.com" (subdomains only), lower case,
                                       no trailing dot, NUL terminated */
} STEPNET_NAME;                     /* 264 bytes */

typedef struct _STEPNET_PROXY {
    UINT16 Family;
    UINT16 Port;
    UINT8 Addr[16];
} STEPNET_PROXY; /* 20 bytes */

/* IOCTL_STEPNET_APPLY_POLICY input: this header, then RuleCount STEPNET_RULE, then
 * NameCount STEPNET_NAME, then ProxyCount STEPNET_PROXY, nothing else. Counts of
 * parts not in Parts must be 0. */
typedef struct _STEPNET_POLICY {
    UINT32 Version;        /* STEPNET_PROTOCOL_VERSION */
    UINT32 Parts;          /* STEPNET_APPLY_* */
    UINT32 RuleCount;
    UINT32 NameCount;
    UINT32 ProxyCount;
    UINT32 Reserved;       /* 0 */
    STEPNET_CONFIG Config; /* with STEPNET_APPLY_CONFIG; renews the lease like SET_CONFIG */
} STEPNET_POLICY;          /* 48 bytes */

/* STEPNET_EVENT.Type */
#define STEPNET_EVENT_CONNECT 1 /* an outbound connection / first datagram (ALE connect) */
#define STEPNET_EVENT_NAME 2    /* a name read from the stream (SNI, Host, proxy request) */

/* STEPNET_EVENT.Verdict */
#define STEPNET_VERDICT_ALLOWED 0
#define STEPNET_VERDICT_BLOCKED 1

/* STEPNET_EVENT.Reason */
#define STEPNET_REASON_NONE 0
#define STEPNET_REASON_ALLOW_RULE 1
#define STEPNET_REASON_NO_RULE 2        /* allowlist: nothing matched */
#define STEPNET_REASON_BLOCK_RULE 3     /* denylist entry */
#define STEPNET_REASON_NAME_DENIED 4    /* SNI / Host / proxy target not allowed */
#define STEPNET_REASON_UNSUPPORTED 5    /* malformed or not inspectable (h2 / TLS to proxy) */
#define STEPNET_REASON_PROXY 6          /* connection to a configured proxy; requests checked in the stream */
#define STEPNET_REASON_LEASE_EXPIRED 7  /* client stopped renewing; enforcement paused */
#define STEPNET_REASON_NAME_ALLOWED 8
#define STEPNET_REASON_CAPACITY 9       /* inspection needed but no capacity / memory */
#define STEPNET_REASON_NO_NAME 10       /* inspected flow carried no readable name */
#define STEPNET_REASON_NAME_BLOCKED 11  /* denylist: a BLOCK name matched */
#define STEPNET_REASON_NAME_GLOBAL 12   /* denylist: a global-blocklist BLOCK name matched */
#define STEPNET_REASON_NAME_AUDITED 13  /* denylist: an AUDIT name matched (allowed) */
#define STEPNET_REASON_BATCH_DROPPED 14 /* an allowed DNS query sent in one batch with a blocked one:
                                           the batch is dropped as a whole, so this query was too */

/* STEPNET_EVENT.NameKind */
#define STEPNET_NAME_NONE 0
#define STEPNET_NAME_TLS_SNI 1
#define STEPNET_NAME_HTTP_HOST 2
#define STEPNET_NAME_PROXY_CONNECT 3
#define STEPNET_NAME_PROXY_ABSOLUTE 4
#define STEPNET_NAME_PROXY_OPAQUE 5 /* proxy traffic we cannot read (TLS to the proxy, HTTP/2) */
#define STEPNET_NAME_DNS 6          /* DNS query over UDP; TargetPort = query type */
#define STEPNET_NAME_DNS_TCP 7      /* DNS query over TCP; TargetPort = query type */

typedef struct _STEPNET_EVENT {
    UINT16 Type;
    UINT16 Verdict;
    UINT32 Reason;
    UINT64 Pid;
    INT64 Time;         /* 100 ns since 1601-01-01 UTC */
    UINT16 Family;
    UINT16 Protocol;
    UINT16 RemotePort;  /* the socket peer (the proxy for proxied requests) */
    UINT16 LocalPort;
    UINT8 RemoteAddr[16];
    UINT16 TargetPort;  /* NAME events: port of the named target */
    UINT16 NameKind;
    UINT32 Seq;         /* increments per event; gaps = dropped events */
    CHAR Name[STEPNET_NAME_LEN];
    WCHAR Path[STEPNET_PATH_CHARS]; /* tail of the process image path (NT device form) */
} STEPNET_EVENT;        /* 568 bytes */

typedef struct _STEPNET_STATS {
    UINT64 Connects;
    UINT64 Blocks;
    UINT64 NameEvents;
    UINT64 EventsDropped;
    UINT64 LeaseExpiries;
    UINT64 FlowsInspected;
    UINT64 DnsQueries;  /* DNS queries read (UDP and TCP) */
    UINT64 DnsBlocked;  /* answered with NXDOMAIN / connection dropped */
    UINT64 ActiveFlows; /* flow contexts allocated now (inspected flows not yet closed) */
    UINT64 DnsBatchDropped; /* allowed DNS queries dropped with a blocked one sent in the same batch */
    UINT32 Mode;
    UINT32 LeaseExpired;
} STEPNET_STATS; /* 88 bytes */

#pragma pack(pop)

#endif
