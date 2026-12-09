/*
 * stepnet.sys - StepSecurity WFP callout driver.
 *
 * Outbound only. Three hooks (each for IPv4 and IPv6):
 *   ALE_AUTH_CONNECT     every new outbound connection / first datagram to a peer:
 *                        process id, image path, remote ip:port, protocol; the
 *                        allow/block verdict is made here, in the kernel.
 *   ALE_FLOW_ESTABLISHED TCP flows we need to read (configured proxy; 443/80 when
 *                        name checks are on) get a small context.
 *   STREAM               reads the first bytes of those flows: TLS SNI, HTTP Host,
 *                        proxy CONNECT / absolute-form requests, DNS over TCP;
 *                        allows the flow (then steps aside) or drops it.
 *   DATAGRAM_DATA        outbound UDP to port 53 (denylist + INSPECT_DNS): reads the
 *                        query name; a blocked name is absorbed and answered with
 *                        an NXDOMAIN injected on the receive path, so the resolver
 *                        never sees the query. Other queries pass untouched to the
 *                        server the system chose (split DNS keeps working).
 *
 * The client (agent.exe / firewall service) sends policy and reads events over
 * \\.\StepNet (SYSTEM only). The driver never waits for the client: verdicts use
 * the policy already in the kernel. If the client stops renewing its lease the
 * driver stops enforcing (fails open) and reports it.
 *
 * WFP objects are added in a dynamic session owned by the driver, so they live
 * exactly as long as the driver, not as long as the client process.
 */
#define POOL_ZERO_DOWN_LEVEL_SUPPORT
#include <ntddk.h>
#include <wdmsec.h>
#pragma warning(push)
#pragma warning(disable : 4201) /* nameless struct/union */
#include <ndis.h>
#include <fwpsk.h>
#pragma warning(pop)
#include <inaddr.h>
#include <in6addr.h>
#include <ip2string.h>
#include <initguid.h>
#include <fwpmk.h>
#include <ntstrsafe.h>

#include "snparse.h"
#include "stepnet_shared.h"

#define SN_TAG 'tNtS'
#define SN_MAX_INSPECT 16384u     /* bytes of a request / hello we will look at */
#define SN_MAX_EVENTS 2048u       /* ring size */
#define SN_MAX_TRACKED_FLOWS 8192 /* new flows needing inspection are refused at ALE beyond this */
#define SN_FLOW_HEADROOM 512      /* flow-established may exceed it by this (ALE/established race) */

#ifndef RPC_C_AUTHN_WINNT
#define RPC_C_AUTHN_WINNT 10
#endif

C_ASSERT(sizeof(STEPNET_CONFIG) == 24);
C_ASSERT(sizeof(STEPNET_RULE) == 24);
C_ASSERT(sizeof(STEPNET_NAME) == 264);
C_ASSERT(sizeof(STEPNET_NAME) == sizeof(sn_name_entry));
C_ASSERT(FIELD_OFFSET(STEPNET_NAME, Action) == FIELD_OFFSET(sn_name_entry, action));
C_ASSERT(FIELD_OFFSET(STEPNET_NAME, Len) == FIELD_OFFSET(sn_name_entry, len));
C_ASSERT(FIELD_OFFSET(STEPNET_NAME, Name) == FIELD_OFFSET(sn_name_entry, name));
C_ASSERT(STEPNET_NAME_ALLOW == SN_ACT_ALLOW && STEPNET_NAME_BLOCK == SN_ACT_BLOCK &&
         STEPNET_NAME_AUDIT == SN_ACT_AUDIT && STEPNET_NAME_EXEMPT == SN_ACT_EXEMPT);
C_ASSERT(STEPNET_NAME_FLAG_GLOBAL == SN_NAME_FLAG_GLOBAL);
C_ASSERT(sizeof(STEPNET_PROXY) == 20);
C_ASSERT(sizeof(STEPNET_EVENT) == 568);
C_ASSERT(sizeof(STEPNET_STATS) == 88);
C_ASSERT(sizeof(STEPNET_POLICY) == 48);
C_ASSERT(sizeof(STEPNET_RULE) == sizeof(sn_rule_entry));
C_ASSERT(FIELD_OFFSET(STEPNET_RULE, PrefixLen) == FIELD_OFFSET(sn_rule_entry, plen));
C_ASSERT(FIELD_OFFSET(STEPNET_RULE, Port) == FIELD_OFFSET(sn_rule_entry, port));
C_ASSERT(FIELD_OFFSET(STEPNET_RULE, Protocol) == FIELD_OFFSET(sn_rule_entry, proto));
C_ASSERT(FIELD_OFFSET(STEPNET_RULE, Addr) == FIELD_OFFSET(sn_rule_entry, addr));
C_ASSERT(STEPNET_FAMILY_V4 == SN_FAMILY_V4 && STEPNET_FAMILY_V6 == SN_FAMILY_V6);
C_ASSERT(STEPNET_RULE_ALLOW == SN_RULE_ALLOW && STEPNET_RULE_BLOCK == SN_RULE_BLOCK);
C_ASSERT(STEPNET_RULE_FLAG_IP_ONLY == SN_RULE_FLAG_IP_ONLY);

#define SN_ALL_FLAGS (STEPNET_FLAG_CHECK_NAMES | STEPNET_FLAG_INSPECT_DNS | STEPNET_FLAG_MATCH_EVENTS_ONLY)
#define SN_DNS_PEEK 288 /* UDP header + DNS header + longest question */
#define SN_NCALLOUTS 8

/* {6c1b8f62-3d7e-4c3a-9a51-2f0d8b7e5a10} .. {...15} */
DEFINE_GUID(SN_SUBLAYER, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x10);
DEFINE_GUID(SN_CALLOUT_CONNECT_V4, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x11);
DEFINE_GUID(SN_CALLOUT_CONNECT_V6, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x12);
DEFINE_GUID(SN_CALLOUT_FLOW_V4, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x13);
DEFINE_GUID(SN_CALLOUT_FLOW_V6, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x14);
DEFINE_GUID(SN_CALLOUT_STREAM_V4, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x15);
DEFINE_GUID(SN_CALLOUT_STREAM_V6, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x16);
DEFINE_GUID(SN_DEVICE_CLASS, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x17);
DEFINE_GUID(SN_CALLOUT_DGRAM_V4, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x18);
DEFINE_GUID(SN_CALLOUT_DGRAM_V6, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x19);

/* ------------------------------------------------------------- state ---- */

typedef enum _SN_KIND { SN_KIND_TLS = 1, SN_KIND_HTTP = 2, SN_KIND_PROXY = 3, SN_KIND_DNS = 4 } SN_KIND;
typedef enum _SN_STATE { SN_ST_REQUEST = 0, SN_ST_WAIT_RESPONSE = 1, SN_ST_DONE = 2 } SN_STATE;

typedef struct _SN_FLOW {
    LIST_ENTRY Link;
    ULONG Epoch; /* the last re-check pass (gScanEpoch) that visited it, under gFlowLock */
    volatile LONG Ref;
    UINT64 FlowId;
    UINT16 LayerId;
    UINT32 CalloutId;
    BOOLEAN Removing;
    SN_KIND Kind;
    SN_STATE State;
    UINT64 Pid;
    UINT16 Family;
    UINT16 RemotePort;
    UINT16 LocalPort;
    UINT8 RemoteAddr[16];
    UINT64 SkipBytes; /* Content-Length body bytes still to pass before the next request */
    BOOLEAN InChunked; /* passing a chunked body */
    BOOLEAN SawNonConnect; /* proxy: a non-CONNECT request was sent on this connection */
    /* denylist: once the proxy opens the CONNECT tunnel, read the TLS name inside it
     * (CONNECT to an IP, or to one name with TLS for another) */
    BOOLEAN TunnelSni;
    UINT16 TunnelPort; /* the CONNECT target port, for the name checks inside the tunnel */
    sn_chunk_state Chunk;
    WCHAR Path[STEPNET_PATH_CHARS];
    UINT8 *Buf; /* SN_MAX_INSPECT bytes, allocated on first use, freed when inspection ends */
    /* the last name this flow was allowed for (under gFlowLock): re-checked on policy change */
    BOOLEAN HasName;
    BOOLEAN Revoked;
    UINT16 NamePort;
    UINT16 NameKind;
    char Name[SN_MAX_NAME + 1];
    /* a second name the same connection carries (the TLS name inside a CONNECT
     * tunnel, a Host header that differs from an absolute-form target): both are
     * re-checked, so blocking either one later closes the connection */
    BOOLEAN HasName2;
    UINT16 Name2Port;
    UINT16 Name2Kind;
    char Name2[SN_MAX_NAME + 1];
} SN_FLOW;

/* The IP rules: entries sorted for lookup, replaced as a whole. */
typedef struct _SN_RULESET {
    STEPNET_RULE *Entries;
    sn_rule_group Groups[SN_RULE_MAX_GROUPS];
    sn_ruletab Tab;
} SN_RULESET;

/* The name policy: entries plus a hash index, replaced as a whole. */
typedef struct _SN_NAMESET {
    STEPNET_NAME *Entries;
    sn_u32 *Bucket;
    sn_u32 *Next;
    sn_nametab Tab;
} SN_NAMESET;

static PDEVICE_OBJECT gDevice;
static HANDLE gEngine;
static UINT32 gCalloutIds[SN_NCALLOUTS]; /* connect v4/v6, flow v4/v6, stream v4/v6, datagram v4/v6 */
static BOOLEAN gCalloutRegistered[SN_NCALLOUTS];

/* NXDOMAIN injection */
static HANDLE gInjection;
static NDIS_HANDLE gNdisObject;
static NDIS_HANDLE gNblPool;
static volatile LONG gPendingInjections;
static volatile LONG gUnloading;

/* policy (EX_SPIN_LOCK: shared in classify, exclusive in IOCTLs) */
static EX_SPIN_LOCK gPolicyLock;
/* bumped (under gPolicyLock, exclusive) on every policy change: a name checked
 * against an older policy is checked again when it is recorded (SnRecordName) */
static volatile LONG gPolicyGen;
static UINT32 gMode = STEPNET_MODE_OBSERVE;
static UINT32 gFlags;
static UINT32 gLeaseMs;
static UINT64 gAgentPid;
static SN_RULESET *gRuleSet; /* NULL = no rules */
/* Policy writers (IOCTLs) run one at a time: a writer builds the new rules / names
 * outside gPolicyLock from what is held, then swaps pointers under it. */
static FAST_MUTEX gPolicyWriteMutex;
static FAST_MUTEX gReauthMutex;
static ULONG gScanEpoch; /* under gFlowLock */
static SN_NAMESET *gNameSet;
static STEPNET_PROXY gProxies[STEPNET_MAX_PROXIES];
static ULONG gProxyCount;
static volatile LONG64 gLastHeartbeat; /* KeQueryInterruptTime */
static volatile LONG gLeaseExpired;

/* events */
static KSPIN_LOCK gEventLock;
static STEPNET_EVENT *gEvents;
static ULONG gEventHead, gEventCount;
static ULONG gEventSeq;
static STEPNET_STATS gStats;

/* flows with contexts, for unload */
static KSPIN_LOCK gFlowLock;
static LIST_ENTRY gFlows;
static LONG gFlowCount;

/* ------------------------------------------------------------ helpers ---- */

static void SnCopyPath(WCHAR *dst, const FWP_BYTE_BLOB *blob) {
    dst[0] = 0;
    if (blob == NULL || blob->data == NULL || blob->size < sizeof(WCHAR)) {
        return;
    }
    SIZE_T chars = blob->size / sizeof(WCHAR);
    const WCHAR *src = (const WCHAR *)blob->data;
    while (chars > 0 && src[chars - 1] == 0) {
        chars--;
    }
    /* keep the tail: the executable name is what matters */
    SIZE_T start = chars > (STEPNET_PATH_CHARS - 1) ? chars - (STEPNET_PATH_CHARS - 1) : 0;
    SIZE_T n = chars - start;
    RtlCopyMemory(dst, src + start, n * sizeof(WCHAR));
    dst[n] = 0;
}

static BOOLEAN SnLeaseOkLocked(void) {
    if (gLeaseMs == 0) {
        return TRUE;
    }
    LONG64 now = (LONG64)KeQueryInterruptTime();
    return (now - gLastHeartbeat) < (LONG64)gLeaseMs * 10000;
}

/* Effective mode; flips to OBSERVE (fail open) while the lease is expired. */
static UINT32 SnEffectiveModeLocked(BOOLEAN *leaseExpired) {
    BOOLEAN ok = SnLeaseOkLocked();
    *leaseExpired = !ok;
    if (!ok) {
        if (InterlockedExchange(&gLeaseExpired, 1) == 0) {
            InterlockedIncrement64((LONG64 *)&gStats.LeaseExpiries);
        }
        return STEPNET_MODE_OBSERVE;
    }
    InterlockedExchange(&gLeaseExpired, 0);
    return gMode;
}

static BOOLEAN SnIsProxyLocked(UINT16 family, const UINT8 *addr, UINT16 port) {
    for (ULONG i = 0; i < gProxyCount; i++) {
        const STEPNET_PROXY *p = &gProxies[i];
        if (p->Family == family && p->Port == port &&
            RtlCompareMemory(p->Addr, addr, family == STEPNET_FAMILY_V4 ? 4 : 16) ==
                (family == STEPNET_FAMILY_V4 ? 4u : 16u)) {
            return TRUE;
        }
    }
    return FALSE;
}

/* Any matching block rule wins; else allow if an allow rule matches. *ipOnly = a
 * matching allow rule is an explicit IP-only rule. One binary search per prefix
 * length in use, not a scan of every rule. */
static UINT8 SnMatchRulesLocked(UINT16 family, const UINT8 *addr, UINT16 port, UINT8 proto, BOOLEAN *ipOnly) {
    int io = 0;
    UINT8 m = sn_ruletab_lookup(gRuleSet ? &gRuleSet->Tab : NULL, family, addr, port, proto, &io);
    *ipOnly = io ? TRUE : FALSE;
    return m;
}

static ULONG SnRuleCountLocked(void) { return gRuleSet ? gRuleSet->Tab.n : 0; }

static void SnNameMatchLocked(const char *name, UINT16 port, sn_name_match *m) {
    sn_nametab_lookup(gNameSet ? &gNameSet->Tab : NULL, name, port, m);
}

static BOOLEAN SnNameAllowedLocked(const char *name, UINT16 port) {
    sn_name_match m;
    SnNameMatchLocked(name, port, &m);
    return m.allow != 0;
}

static ULONG SnNameCountLocked(void) { return gNameSet ? gNameSet->Tab.n : 0; }
static ULONG SnDenyNameCountLocked(void) { return gNameSet ? gNameSet->Tab.deny : 0; }

/* Denylist verdict for a name: reason NONE when nothing (or an EXEMPT entry) matched. */
static UINT32 SnDenyReasonLocked(const char *name, UINT16 port, BOOLEAN *block) {
    sn_name_match m;
    SnNameMatchLocked(name, port, &m);
    *block = FALSE;
    if (!m.found) {
        return STEPNET_REASON_NONE;
    }
    switch (m.action) {
    case SN_ACT_BLOCK:
        *block = TRUE;
        return (m.flags & SN_NAME_FLAG_GLOBAL) ? STEPNET_REASON_NAME_GLOBAL : STEPNET_REASON_NAME_BLOCKED;
    case SN_ACT_AUDIT:
        return STEPNET_REASON_NAME_AUDITED;
    }
    return STEPNET_REASON_NONE; /* EXEMPT */
}

static void SnFreeNameSet(SN_NAMESET *ns) {
    if (ns == NULL) {
        return;
    }
    if (ns->Entries) {
        ExFreePoolWithTag(ns->Entries, SN_TAG);
    }
    if (ns->Bucket) {
        ExFreePoolWithTag(ns->Bucket, SN_TAG);
    }
    if (ns->Next) {
        ExFreePoolWithTag(ns->Next, SN_TAG);
    }
    ExFreePoolWithTag(ns, SN_TAG);
}

/* "1.2.3.4" / "2001:db8::1" target in a proxy request: check it like an address. */
static BOOLEAN SnParseIpLiteral(const char *s, UINT16 *family, UINT8 addr[16]) {
    const char *term;
    IN_ADDR v4;
    IN6_ADDR v6;
    RtlZeroMemory(addr, 16);
    if (NT_SUCCESS(RtlIpv4StringToAddressA(s, TRUE, &term, &v4)) && *term == 0) {
        RtlCopyMemory(addr, &v4, 4);
        *family = STEPNET_FAMILY_V4;
        return TRUE;
    }
    if (NT_SUCCESS(RtlIpv6StringToAddressA(s, &term, &v6)) && *term == 0) {
        RtlCopyMemory(addr, &v6, 16);
        *family = STEPNET_FAMILY_V6;
        return TRUE;
    }
    return FALSE;
}

/* MATCH_EVENTS_ONLY: only blocks and name-policy matches reach the client. */
static BOOLEAN SnWantEvent(const STEPNET_EVENT *ev) {
    if (!(ReadULongNoFence((ULONG *)&gFlags) & STEPNET_FLAG_MATCH_EVENTS_ONLY)) {
        return TRUE;
    }
    return ev->Verdict == STEPNET_VERDICT_BLOCKED || ev->Reason == STEPNET_REASON_NAME_AUDITED ||
           ev->Reason == STEPNET_REASON_NAME_BLOCKED || ev->Reason == STEPNET_REASON_NAME_GLOBAL;
}

static void SnPushEvent(const STEPNET_EVENT *ev) {
    if (!SnWantEvent(ev)) {
        return;
    }
    KLOCK_QUEUE_HANDLE lh;
    KeAcquireInStackQueuedSpinLock(&gEventLock, &lh);
    ULONG slot;
    if (gEventCount == SN_MAX_EVENTS) {
        /* overwrite the oldest; the client sees the Seq gap */
        gEventHead = (gEventHead + 1) % SN_MAX_EVENTS;
        gEventCount--;
        InterlockedIncrement64((LONG64 *)&gStats.EventsDropped);
    }
    slot = (gEventHead + gEventCount) % SN_MAX_EVENTS;
    gEvents[slot] = *ev;
    gEvents[slot].Seq = ++gEventSeq;
    gEventCount++;
    KeReleaseInStackQueuedSpinLock(&lh);
}

static void SnFillTime(STEPNET_EVENT *ev) {
    LARGE_INTEGER t;
    KeQuerySystemTimePrecise(&t);
    ev->Time = t.QuadPart;
}

static void SnNameEvent(const SN_FLOW *f, UINT16 kind, const char *name, UINT16 targetPort, UINT16 verdict,
                        UINT32 reason) {
    STEPNET_EVENT *ev = (STEPNET_EVENT *)ExAllocatePoolZero(NonPagedPoolNx, sizeof(STEPNET_EVENT), SN_TAG);
    if (ev == NULL) {
        InterlockedIncrement64((LONG64 *)&gStats.EventsDropped);
        return;
    }
    ev->Type = STEPNET_EVENT_NAME;
    ev->Verdict = verdict;
    ev->Reason = reason;
    ev->Pid = f->Pid;
    SnFillTime(ev);
    ev->Family = f->Family;
    ev->Protocol = 6;
    ev->RemotePort = f->RemotePort;
    ev->LocalPort = f->LocalPort;
    RtlCopyMemory(ev->RemoteAddr, f->RemoteAddr, 16);
    ev->TargetPort = targetPort;
    ev->NameKind = kind;
    if (name) {
        RtlStringCchCopyA(ev->Name, STEPNET_NAME_LEN, name);
    }
    RtlCopyMemory(ev->Path, f->Path, sizeof(ev->Path));
    InterlockedIncrement64((LONG64 *)&gStats.NameEvents);
    if (verdict == STEPNET_VERDICT_BLOCKED) {
        InterlockedIncrement64((LONG64 *)&gStats.Blocks);
    }
    SnPushEvent(ev);
    ExFreePoolWithTag(ev, SN_TAG);
}

static void SnFlowRef(SN_FLOW *f) { InterlockedIncrement(&f->Ref); }

static LONG SnPolicyGen(void) { return InterlockedCompareExchange(&gPolicyGen, 0, 0); }

static UINT32 SnTargetReason(const char *host, UINT16 port, UINT32 mode, BOOLEAN *allowed);
static UINT32 SnModeNow(void);
static BOOLEAN SnShouldDrop(UINT32 mode, BOOLEAN allowed);

/*
 * Remembers a name a flow was allowed for, so a later policy change can revoke it
 * (second: the flow's second name slot). gen is SnPolicyGen() read before the name
 * was checked: if the policy changed since, SnReauthorize may already have scanned
 * this flow without the name, so it is checked again here, under gFlowLock (the
 * same lock order as SnReauthorize: flow lock, then policy lock). Returns FALSE if
 * the name is now denied (*reason says why); the caller drops the connection.
 */
static BOOLEAN SnRecordName(SN_FLOW *f, BOOLEAN second, UINT16 kind, const char *name, UINT16 port, LONG gen,
                            UINT32 *reason) {
    BOOLEAN ok = TRUE;
    *reason = STEPNET_REASON_NONE;
    KLOCK_QUEUE_HANDLE lh;
    KeAcquireInStackQueuedSpinLock(&gFlowLock, &lh);
    if (second) {
        RtlStringCchCopyA(f->Name2, sizeof(f->Name2), name);
        f->Name2Port = port;
        f->Name2Kind = kind;
        f->HasName2 = TRUE;
    } else {
        RtlStringCchCopyA(f->Name, sizeof(f->Name), name);
        f->NamePort = port;
        f->NameKind = kind;
        f->HasName = TRUE;
    }
    if (SnPolicyGen() != gen) {
        UINT32 mode = SnModeNow();
        BOOLEAN allowed;
        UINT32 r = SnTargetReason(name, port, mode, &allowed);
        if (SnShouldDrop(mode, allowed)) {
            f->Revoked = TRUE;
            ok = FALSE;
            *reason = r;
        }
    }
    KeReleaseInStackQueuedSpinLock(&lh);
    return ok;
}

static void SnFlowDeref(SN_FLOW *f) {
    if (InterlockedDecrement(&f->Ref) == 0) {
        if (f->Buf) {
            ExFreePoolWithTag(f->Buf, SN_TAG);
        }
        ExFreePoolWithTag(f, SN_TAG);
    }
}

/* ------------------------------------------------------------ decide ---- */

/* What a new outbound connection needs, from the policy at this moment. */
typedef struct _SN_DECISION {
    UINT32 Mode;
    BOOLEAN LeaseExpired;
    BOOLEAN IsAgent;
    BOOLEAN Block;
    UINT32 Reason;
    SN_KIND Inspect; /* 0 = no stream inspection */
} SN_DECISION;

/* Whether an UNREADABLE flow is dropped: proxy flows in allowlist and denylist, name
 * checks only in allowlist. (A readable name that a denylist BLOCK entry matches is
 * dropped in denylist too: see SnShouldDrop.) */
static BOOLEAN SnEnforcing(SN_KIND kind, UINT32 mode) {
    if (kind == SN_KIND_PROXY) {
        return mode != STEPNET_MODE_OBSERVE;
    }
    return mode == STEPNET_MODE_ALLOWLIST;
}

/* A name was read and checked: drop it? (observe never drops) */
static BOOLEAN SnShouldDrop(UINT32 mode, BOOLEAN allowed) { return mode != STEPNET_MODE_OBSERVE && !allowed; }

static void SnDecideLocked(UINT16 family, const UINT8 *addr, UINT16 rport, UINT8 proto, UINT64 pid, SN_DECISION *d) {
    RtlZeroMemory(d, sizeof(*d));
    d->Mode = SnEffectiveModeLocked(&d->LeaseExpired);
    d->IsAgent = gAgentPid != 0 && pid == gAgentPid;
    if (d->IsAgent) {
        return;
    }
    BOOLEAN ipOnly = FALSE;
    UINT8 m = SnMatchRulesLocked(family, addr, rport, proto, &ipOnly);
    BOOLEAN enforcing = d->Mode == STEPNET_MODE_ALLOWLIST || d->Mode == STEPNET_MODE_DENYLIST;
    if (enforcing && m == STEPNET_RULE_BLOCK) {
        d->Block = TRUE; /* a block rule wins even over a configured proxy */
        d->Reason = STEPNET_REASON_BLOCK_RULE;
        return;
    }
    if (proto == 6 && SnIsProxyLocked(family, addr, rport)) {
        d->Reason = STEPNET_REASON_PROXY; /* requests are checked in the stream, in every mode */
        d->Inspect = SN_KIND_PROXY;
        return;
    }
    if (d->Mode == STEPNET_MODE_ALLOWLIST || d->Mode == STEPNET_MODE_DENYLIST) {
        if (m == STEPNET_RULE_BLOCK) {
            d->Block = TRUE;
            d->Reason = STEPNET_REASON_BLOCK_RULE;
            return;
        }
        if (m == STEPNET_RULE_ALLOW) {
            d->Reason = STEPNET_REASON_ALLOW_RULE;
        } else if (d->Mode == STEPNET_MODE_ALLOWLIST) {
            d->Block = TRUE;
            d->Reason = STEPNET_REASON_NO_RULE;
            return;
        }
    } else if (d->LeaseExpired) {
        d->Reason = STEPNET_REASON_LEASE_EXPIRED;
    }
    /* Name checks: an address allowed only because an allowed name resolved to
     * it must carry that name. Explicit IP-only rules need no name. Observe mode
     * reads names for reporting. */
    if (proto == 6 && (gFlags & STEPNET_FLAG_CHECK_NAMES) && (rport == 443 || rport == 80) &&
        (d->Mode == STEPNET_MODE_ALLOWLIST || d->Mode == STEPNET_MODE_OBSERVE ||
         (d->Mode == STEPNET_MODE_DENYLIST && SnDenyNameCountLocked() > 0)) &&
        !(m == STEPNET_RULE_ALLOW && ipOnly)) {
        d->Inspect = rport == 443 ? SN_KIND_TLS : SN_KIND_HTTP;
    }
    /* DNS over TCP: queries read like UDP ones; a blocked name drops the connection */
    if (proto == 6 && rport == 53 && d->Mode == STEPNET_MODE_DENYLIST && (gFlags & STEPNET_FLAG_INSPECT_DNS) &&
        SnDenyNameCountLocked() > 0) {
        d->Inspect = SN_KIND_DNS;
    }
}

/* Connect event (also used for capacity failures seen at flow-established). */
static void SnConnectEvent(UINT64 pid, UINT16 family, UINT8 proto, const UINT8 *addr, UINT16 rport, UINT16 lport,
                           const FWP_BYTE_BLOB *app, BOOLEAN blocked, UINT32 reason) {
    STEPNET_EVENT *ev = (STEPNET_EVENT *)ExAllocatePoolZero(NonPagedPoolNx, sizeof(STEPNET_EVENT), SN_TAG);
    if (ev == NULL) {
        InterlockedIncrement64((LONG64 *)&gStats.EventsDropped);
        return;
    }
    ev->Type = STEPNET_EVENT_CONNECT;
    ev->Verdict = blocked ? STEPNET_VERDICT_BLOCKED : STEPNET_VERDICT_ALLOWED;
    ev->Reason = reason;
    ev->Pid = pid;
    SnFillTime(ev);
    ev->Family = family;
    ev->Protocol = proto;
    ev->RemotePort = rport;
    ev->LocalPort = lport;
    RtlCopyMemory(ev->RemoteAddr, addr, 16);
    SnCopyPath(ev->Path, app);
    SnPushEvent(ev);
    ExFreePoolWithTag(ev, SN_TAG);
}

/* Reads the 5-tuple fields of the ALE connect / flow established layers. */
typedef struct _SN_TUPLE {
    UINT16 Family;
    UINT8 Proto;
    UINT16 RemotePort;
    UINT16 LocalPort;
    UINT32 CondFlags;
    UINT32 Direction;
    UINT8 Addr[16];
    const FWP_BYTE_BLOB *App;
} SN_TUPLE;

static void SnReadTuple(const FWPS_INCOMING_VALUES0 *in, SN_TUPLE *t) {
    RtlZeroMemory(t, sizeof(*t));
    const FWPS_INCOMING_VALUE0 *v = in->incomingValue;
    UINT32 a = 0;
    switch (in->layerId) {
    case FWPS_LAYER_ALE_AUTH_CONNECT_V4:
        t->Family = STEPNET_FAMILY_V4;
        a = v[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;
        t->RemotePort = v[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16;
        t->LocalPort = v[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT].value.uint16;
        t->Proto = v[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL].value.uint8;
        t->CondFlags = v[FWPS_FIELD_ALE_AUTH_CONNECT_V4_FLAGS].value.uint32;
        t->App = v[FWPS_FIELD_ALE_AUTH_CONNECT_V4_ALE_APP_ID].value.byteBlob;
        t->Direction = FWP_DIRECTION_OUTBOUND;
        break;
    case FWPS_LAYER_ALE_AUTH_CONNECT_V6:
        t->Family = STEPNET_FAMILY_V6;
        if (v[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS].value.byteArray16) {
            RtlCopyMemory(t->Addr, v[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS].value.byteArray16->byteArray16, 16);
        }
        t->RemotePort = v[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT].value.uint16;
        t->LocalPort = v[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_PORT].value.uint16;
        t->Proto = v[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_PROTOCOL].value.uint8;
        t->CondFlags = v[FWPS_FIELD_ALE_AUTH_CONNECT_V6_FLAGS].value.uint32;
        t->App = v[FWPS_FIELD_ALE_AUTH_CONNECT_V6_ALE_APP_ID].value.byteBlob;
        t->Direction = FWP_DIRECTION_OUTBOUND;
        return;
    case FWPS_LAYER_ALE_FLOW_ESTABLISHED_V4:
        t->Family = STEPNET_FAMILY_V4;
        a = v[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_ADDRESS].value.uint32;
        t->RemotePort = v[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_PORT].value.uint16;
        t->LocalPort = v[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_PORT].value.uint16;
        t->Proto = v[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_PROTOCOL].value.uint8;
        t->Direction = v[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_DIRECTION].value.uint32;
        t->App = v[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_ALE_APP_ID].value.byteBlob;
        break;
    case FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6:
        t->Family = STEPNET_FAMILY_V6;
        if (v[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_ADDRESS].value.byteArray16) {
            RtlCopyMemory(t->Addr, v[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_ADDRESS].value.byteArray16->byteArray16,
                          16);
        }
        t->RemotePort = v[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_PORT].value.uint16;
        t->LocalPort = v[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_LOCAL_PORT].value.uint16;
        t->Proto = v[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_PROTOCOL].value.uint8;
        t->Direction = v[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_DIRECTION].value.uint32;
        t->App = v[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_ALE_APP_ID].value.byteBlob;
        return;
    default:
        return;
    }
    t->Addr[0] = (UINT8)(a >> 24);
    t->Addr[1] = (UINT8)(a >> 16);
    t->Addr[2] = (UINT8)(a >> 8);
    t->Addr[3] = (UINT8)a;
}

/* ------------------------------------------------- ALE_AUTH_CONNECT ---- */

static void NTAPI SnClassifyConnect(const FWPS_INCOMING_VALUES0 *inFixed, const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
                                    void *layerData, const void *classifyContext, const FWPS_FILTER3 *filter,
                                    UINT64 flowContext, FWPS_CLASSIFY_OUT0 *out) {
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    BOOLEAN canWrite = (out->rights & FWPS_RIGHT_ACTION_WRITE) != 0;
    if (!canWrite && out->actionType == FWP_ACTION_BLOCK) {
        return; /* already hard-blocked by a higher-priority filter */
    }
    SN_TUPLE t;
    SnReadTuple(inFixed, &t);
    UINT64 pid = FWPS_IS_METADATA_FIELD_PRESENT(inMeta, FWPS_METADATA_FIELD_PROCESS_ID) ? inMeta->processId : 0;

    SN_DECISION d;
    KIRQL irql = ExAcquireSpinLockShared(&gPolicyLock);
    SnDecideLocked(t.Family, t.Addr, t.RemotePort, t.Proto, pid, &d);
    ExReleaseSpinLockShared(&gPolicyLock, irql);

    /* A flow that must be read needs an inspection slot: decide here, where we
     * can still block, instead of at flow-established, where we cannot. */
    if (!d.Block && d.Inspect != 0 && gFlowCount >= SN_MAX_TRACKED_FLOWS) {
        d.Reason = STEPNET_REASON_CAPACITY;
        d.Block = SnEnforcing(d.Inspect, d.Mode);
    }

    if (d.Block) {
        /* also vetoes a hard permit from another provider (rights already cleared) */
        out->actionType = FWP_ACTION_BLOCK;
        out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    } else if (canWrite) {
        out->actionType = FWP_ACTION_PERMIT;
    }

    if (d.IsAgent || ((t.CondFlags & FWP_CONDITION_FLAG_IS_REAUTHORIZE) && !d.Block)) {
        return; /* no event for the client itself or for a re-authorization that changed nothing */
    }
    InterlockedIncrement64((LONG64 *)&gStats.Connects);
    if (d.Block) {
        InterlockedIncrement64((LONG64 *)&gStats.Blocks);
    }
    SnConnectEvent(pid, t.Family, t.Proto, t.Addr, t.RemotePort, t.LocalPort, t.App, d.Block, d.Reason);
}

/* --------------------------------------------- ALE_FLOW_ESTABLISHED ---- */

/* Inspection could not be set up for a flow that needed it. */
static void SnInspectionUnavailable(UINT64 flowHandle, UINT64 pid, const SN_TUPLE *t, SN_KIND kind, UINT32 mode) {
    BOOLEAN enforce = SnEnforcing(kind, mode);
    if (enforce) {
        FwpsFlowAbort0(flowHandle);
        InterlockedIncrement64((LONG64 *)&gStats.Blocks);
    }
    SnConnectEvent(pid, t->Family, t->Proto, t->Addr, t->RemotePort, t->LocalPort, t->App, enforce,
                   STEPNET_REASON_CAPACITY);
}

static void NTAPI SnClassifyFlow(const FWPS_INCOMING_VALUES0 *inFixed, const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
                                 void *layerData, const void *classifyContext, const FWPS_FILTER3 *filter,
                                 UINT64 flowContext, FWPS_CLASSIFY_OUT0 *out) {
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    out->actionType = FWP_ACTION_CONTINUE; /* inspection only */
    if (gUnloading || !FWPS_IS_METADATA_FIELD_PRESENT(inMeta, FWPS_METADATA_FIELD_FLOW_HANDLE)) {
        return;
    }
    SN_TUPLE t;
    SnReadTuple(inFixed, &t);
    if (t.Direction != FWP_DIRECTION_OUTBOUND || t.Proto != 6) {
        return;
    }
    BOOLEAN v6 = t.Family == STEPNET_FAMILY_V6;
    UINT64 pid = FWPS_IS_METADATA_FIELD_PRESENT(inMeta, FWPS_METADATA_FIELD_PROCESS_ID) ? inMeta->processId : 0;

    SN_DECISION d;
    KIRQL irql = ExAcquireSpinLockShared(&gPolicyLock);
    SnDecideLocked(t.Family, t.Addr, t.RemotePort, t.Proto, pid, &d);
    ExReleaseSpinLockShared(&gPolicyLock, irql);
    if (d.Block || d.Inspect == 0) {
        return;
    }
    if (InterlockedIncrement(&gFlowCount) > SN_MAX_TRACKED_FLOWS + SN_FLOW_HEADROOM) {
        InterlockedDecrement(&gFlowCount);
        SnInspectionUnavailable(inMeta->flowHandle, pid, &t, d.Inspect, d.Mode);
        return;
    }
    SN_FLOW *f = (SN_FLOW *)ExAllocatePoolZero(NonPagedPoolNx, sizeof(SN_FLOW), SN_TAG);
    if (f == NULL) {
        InterlockedDecrement(&gFlowCount);
        SnInspectionUnavailable(inMeta->flowHandle, pid, &t, d.Inspect, d.Mode);
        return;
    }
    f->Ref = 1; /* owned by the WFP association, released in flowDeleteFn */
    f->FlowId = inMeta->flowHandle;
    f->LayerId = v6 ? FWPS_LAYER_STREAM_V6 : FWPS_LAYER_STREAM_V4;
    f->CalloutId = v6 ? gCalloutIds[5] : gCalloutIds[4];
    f->Kind = d.Inspect;
    f->State = SN_ST_REQUEST;
    f->Pid = pid;
    f->Family = t.Family;
    f->RemotePort = t.RemotePort;
    f->LocalPort = t.LocalPort;
    RtlCopyMemory(f->RemoteAddr, t.Addr, 16);
    SnCopyPath(f->Path, t.App);

    /* Association happens under gFlowLock so the unload sweep (which sets
     * gUnloading under the same lock) sees every associated flow. */
    KLOCK_QUEUE_HANDLE lh;
    NTSTATUS st = STATUS_SHUTDOWN_IN_PROGRESS;
    KeAcquireInStackQueuedSpinLock(&gFlowLock, &lh);
    if (!gUnloading) {
        st = FwpsFlowAssociateContext0(f->FlowId, f->LayerId, f->CalloutId, (UINT64)(ULONG_PTR)f);
        if (NT_SUCCESS(st)) {
            f->Epoch = gScanEpoch; /* new flows go to the tail: see SnReauthorize */
            InsertTailList(&gFlows, &f->Link);
        }
    }
    KeReleaseInStackQueuedSpinLock(&lh);
    if (!NT_SUCCESS(st)) {
        InterlockedDecrement(&gFlowCount);
        SnFlowDeref(f);
        if (st != STATUS_SHUTDOWN_IN_PROGRESS) {
            SnInspectionUnavailable(inMeta->flowHandle, pid, &t, d.Inspect, d.Mode);
        }
        return;
    }
    InterlockedIncrement64((LONG64 *)&gStats.FlowsInspected);
}

static void NTAPI SnFlowDelete(UINT16 layerId, UINT32 calloutId, UINT64 flowContext) {
    UNREFERENCED_PARAMETER(layerId);
    UNREFERENCED_PARAMETER(calloutId);
    SN_FLOW *f = (SN_FLOW *)(ULONG_PTR)flowContext;
    if (f == NULL) {
        return;
    }
    KLOCK_QUEUE_HANDLE lh;
    KeAcquireInStackQueuedSpinLock(&gFlowLock, &lh);
    RemoveEntryList(&f->Link);
    InitializeListHead(&f->Link);
    KeReleaseInStackQueuedSpinLock(&lh);
    InterlockedDecrement(&gFlowCount);
    SnFlowDeref(f);
}

/* ------------------------------------------------------------ STREAM ---- */

static void SnPermitBytes(FWPS_STREAM_CALLOUT_IO_PACKET0 *io, FWPS_CLASSIFY_OUT0 *out, SIZE_T n) {
    io->streamAction = FWPS_STREAM_ACTION_NONE;
    io->countBytesEnforced = n;
    out->actionType = FWP_ACTION_PERMIT;
}

static void SnAllowConnection(FWPS_STREAM_CALLOUT_IO_PACKET0 *io, FWPS_CLASSIFY_OUT0 *out, SN_FLOW *f) {
    if (f) {
        f->State = SN_ST_DONE;
    }
    io->streamAction = FWPS_STREAM_ACTION_ALLOW_CONNECTION;
    io->countBytesEnforced = 0;
    out->actionType = FWP_ACTION_PERMIT;
}

static void SnDropConnection(FWPS_STREAM_CALLOUT_IO_PACKET0 *io, FWPS_CLASSIFY_OUT0 *out, SN_FLOW *f) {
    f->State = SN_ST_DONE;
    io->streamAction = FWPS_STREAM_ACTION_DROP_CONNECTION;
    io->countBytesEnforced = 0;
    out->actionType = FWP_ACTION_NONE; /* ignored for stream actions other than NONE */
}

/* Enforcing: drop; otherwise stop inspecting and let the flow run. */
static void SnGiveUp(FWPS_STREAM_CALLOUT_IO_PACKET0 *io, FWPS_CLASSIFY_OUT0 *out, SN_FLOW *f, BOOLEAN enforce) {
    if (enforce) {
        SnDropConnection(io, out, f);
    } else {
        SnAllowConnection(io, out, f);
    }
}

/* Returns FALSE if it asked for more data (caller returns). */
static BOOLEAN SnNeedMore(FWPS_STREAM_CALLOUT_IO_PACKET0 *io, FWPS_CLASSIFY_OUT0 *out, SIZE_T have, SIZE_T want) {
    if (want <= have || want > SN_MAX_INSPECT || (out->flags & FWPS_CLASSIFY_OUT_FLAG_NO_MORE_DATA) ||
        (out->flags & FWPS_CLASSIFY_OUT_FLAG_BUFFER_LIMIT_REACHED)) {
        return TRUE; /* cannot wait: caller treats it as unreadable */
    }
    io->streamAction = FWPS_STREAM_ACTION_NEED_MORE_DATA;
    io->countBytesRequired = (UINT32)(want - have); /* additional bytes (FWPS_STREAM_CALLOUT_IO_PACKET0) */
    io->countBytesEnforced = 0;
    out->actionType = FWP_ACTION_NONE;
    return FALSE;
}

static UINT32 SnModeNow(void) {
    BOOLEAN expired;
    KIRQL irql = ExAcquireSpinLockShared(&gPolicyLock);
    UINT32 mode = SnEffectiveModeLocked(&expired);
    ExReleaseSpinLockShared(&gPolicyLock, irql);
    return mode;
}

/*
 * Policy for a name read from a stream (proxy target, SNI, Host).
 * Allowlist: an allow rule (IP literal) or an allowed name. Denylist: not hit
 * by a block rule (IP literal) or a BLOCK name (EXEMPT wins). Observe: the allowlist answer,
 * reported only ("would be blocked"), or NONE when no names are configured.
 */
static UINT32 SnTargetReason(const char *host, UINT16 port, UINT32 mode, BOOLEAN *allowed) {
    UINT16 fam;
    UINT8 addr[16];
    BOOLEAN ipOnly;
    BOOLEAN ok;
    UINT32 reason;
    KIRQL irql = ExAcquireSpinLockShared(&gPolicyLock);
    BOOLEAN literal = SnParseIpLiteral(host, &fam, addr);
    UINT8 m = literal ? SnMatchRulesLocked(fam, addr, port, 6, &ipOnly) : 0;
    if (mode == STEPNET_MODE_DENYLIST) {
        if (literal) {
            ok = m != STEPNET_RULE_BLOCK;
            reason = ok ? STEPNET_REASON_NONE : STEPNET_REASON_BLOCK_RULE;
        } else {
            BOOLEAN block;
            reason = SnDenyReasonLocked(host, port, &block);
            ok = !block;
        }
    } else {
        ok = literal ? m == STEPNET_RULE_ALLOW : SnNameAllowedLocked(host, port);
        reason = ok ? STEPNET_REASON_NAME_ALLOWED : STEPNET_REASON_NAME_DENIED;
        if (mode == STEPNET_MODE_OBSERVE && SnNameCountLocked() == 0 && SnRuleCountLocked() == 0) {
            reason = STEPNET_REASON_NONE;
        }
    }
    ExReleaseSpinLockShared(&gPolicyLock, irql);
    *allowed = ok;
    return reason;
}

/* An outbound request head on a proxy or port-80 flow. */
static void SnHandleRequest(SN_FLOW *f, const UINT8 *buf, SIZE_T have, FWPS_STREAM_CALLOUT_IO_PACKET0 *io,
                            FWPS_CLASSIFY_OUT0 *out) {
    UINT32 mode = SnModeNow();
    BOOLEAN enforce = SnEnforcing(f->Kind, mode);
    BOOLEAN proxy = f->Kind == SN_KIND_PROXY;
    UINT16 opaqueKind = proxy ? STEPNET_NAME_PROXY_OPAQUE : STEPNET_NAME_HTTP_HOST;
    UINT16 verdict = enforce ? STEPNET_VERDICT_BLOCKED : STEPNET_VERDICT_ALLOWED;
    sn_http_request req;
    sn_result r = sn_parse_http_request(buf, have, SN_MAX_INSPECT, &req);

    if (r == SN_NEED_MORE) {
        if (!SnNeedMore(io, out, have, have + 1)) {
            return;
        }
        r = SN_MALFORMED; /* too big or the flow is ending */
    }
    if (r == SN_NOT_MATCH) {
        if (proxy && f->State == SN_ST_WAIT_RESPONSE) {
            /* tunnel bytes before the proxy answered CONNECT: if CONNECT fails the
             * proxy would read them as a request, so do not let them through */
            SnNameEvent(f, opaqueKind, NULL, 0, verdict, STEPNET_REASON_UNSUPPORTED);
            SnGiveUp(io, out, f, enforce);
            return;
        }
        /* not HTTP: TLS to the proxy, SOCKS, or a non-HTTP protocol on port 80 */
        SnNameEvent(f, opaqueKind, NULL, proxy ? 0 : f->RemotePort, verdict,
                    proxy ? STEPNET_REASON_UNSUPPORTED : STEPNET_REASON_NO_NAME);
        SnGiveUp(io, out, f, enforce);
        return;
    }
    if (r == SN_MALFORMED || req.http2_preface || (!proxy && req.kind == SN_HTTP_CONNECT) ||
        (proxy && f->State == SN_ST_WAIT_RESPONSE)) {
        /* malformed, HTTP/2, CONNECT to a non-proxy, or a request pipelined behind
         * a pending CONNECT (its response could be mistaken for CONNECT's) */
        SnNameEvent(f, opaqueKind, NULL, 0, verdict, STEPNET_REASON_UNSUPPORTED);
        SnGiveUp(io, out, f, enforce);
        return;
    }

    /* one request head */
    UINT16 kind = STEPNET_NAME_HTTP_HOST;
    UINT16 tport = f->RemotePort; /* direct: the socket's port, never the Host port */
    if (proxy) {
        if (req.kind == SN_HTTP_CONNECT) {
            kind = STEPNET_NAME_PROXY_CONNECT;
            if (f->SawNonConnect) {
                /* CONNECT after a plain request on the same connection: the earlier
                 * request's response could be read as CONNECT's answer */
                SnNameEvent(f, kind, req.host, req.port, verdict, STEPNET_REASON_UNSUPPORTED);
                SnGiveUp(io, out, f, enforce);
                return;
            }
        } else if (req.kind == SN_HTTP_ABSOLUTE) {
            kind = STEPNET_NAME_PROXY_ABSOLUTE;
            f->SawNonConnect = TRUE;
        } else {
            /* origin-form to a proxy is a request for the proxy itself */
            SnNameEvent(f, STEPNET_NAME_PROXY_OPAQUE, req.has_host ? req.host : NULL, 0, verdict,
                        STEPNET_REASON_UNSUPPORTED);
            SnGiveUp(io, out, f, enforce);
            return;
        }
        tport = req.port;
    }
    if (!req.has_host) {
        /* HTTP/1.0 without Host: no name to check */
        SnNameEvent(f, kind, NULL, tport, verdict, STEPNET_REASON_NO_NAME);
        SnGiveUp(io, out, f, enforce);
        return;
    }
    BOOLEAN allowed;
    LONG gen = SnPolicyGen();
    UINT32 reason = SnTargetReason(req.host, tport, mode, &allowed);
    BOOLEAN drop = SnShouldDrop(mode, allowed);
    SnNameEvent(f, kind, req.host, tport, drop ? STEPNET_VERDICT_BLOCKED : STEPNET_VERDICT_ALLOWED, reason);
    if (drop) {
        SnDropConnection(io, out, f);
        return;
    }
    if (proxy && mode == STEPNET_MODE_DENYLIST && req.kind == SN_HTTP_ABSOLUTE && req.has_header_host &&
        strcmp(req.header_host, req.host) != 0) {
        /* GET http://<ip>/ with Host: <denied name>: the origin server serves the Host name */
        BOOLEAN hostAllowed;
        UINT32 hostReason = SnTargetReason(req.header_host, tport, mode, &hostAllowed);
        if (SnShouldDrop(mode, hostAllowed)) {
            SnNameEvent(f, STEPNET_NAME_HTTP_HOST, req.header_host, tport, STEPNET_VERDICT_BLOCKED, hostReason);
            SnDropConnection(io, out, f);
            return;
        }
        if (hostReason != STEPNET_REASON_NONE) {
            /* an audited (or otherwise matched) Host: report it, or match-only event mode hides it */
            SnNameEvent(f, STEPNET_NAME_HTTP_HOST, req.header_host, tport, STEPNET_VERDICT_ALLOWED, hostReason);
        }
    }
    UINT32 late;
    if (!SnRecordName(f, FALSE, kind, req.host, tport, gen, &late) ||
        (proxy && mode == STEPNET_MODE_DENYLIST && req.kind == SN_HTTP_ABSOLUTE && req.has_header_host &&
         strcmp(req.header_host, req.host) != 0 &&
         !SnRecordName(f, TRUE, STEPNET_NAME_HTTP_HOST, req.header_host, tport, gen, &late))) {
        /* the policy changed while we checked, and now denies it */
        SnNameEvent(f, kind, req.host, tport, STEPNET_VERDICT_BLOCKED, late);
        SnDropConnection(io, out, f);
        return;
    }
    if (req.kind == SN_HTTP_CONNECT) {
        if (mode == STEPNET_MODE_DENYLIST) {
            f->TunnelSni = TRUE;
            f->TunnelPort = tport;
        }
        /* keep reading until the proxy answers 2xx (a 407 may be followed by another CONNECT) */
        f->State = SN_ST_WAIT_RESPONSE;
        SnPermitBytes(io, out, req.header_len);
        return;
    }
    if (req.chunked) {
        sn_chunk_init(&f->Chunk);
        f->InChunked = TRUE;
    } else {
        f->SkipBytes = req.content_length;
    }
    SnPermitBytes(io, out, req.header_len);
}

static void SnHandleTls(SN_FLOW *f, UINT8 *buf, SIZE_T have, FWPS_STREAM_CALLOUT_IO_PACKET0 *io,
                        FWPS_CLASSIFY_OUT0 *out) {
    char name[SN_MAX_NAME + 1];
    sn_size need = 0;
    UINT32 mode = SnModeNow();
    BOOLEAN enforce = SnEnforcing(f->Kind, mode);
    UINT16 verdict = enforce ? STEPNET_VERDICT_BLOCKED : STEPNET_VERDICT_ALLOWED;
    UINT16 port = f->TunnelSni ? f->TunnelPort : f->RemotePort; /* inside a tunnel: the CONNECT port */
    sn_result r = sn_parse_tls_sni(buf, have, name, &need);
    if (r == SN_NEED_MORE) {
        if (!SnNeedMore(io, out, have, need)) {
            return;
        }
        r = SN_MALFORMED; /* larger than we inspect, or the flow is ending: unreadable */
    }
    if (r == SN_NOT_MATCH || (r == SN_OK && name[0] == 0)) {
        /* not TLS, or TLS without SNI: no name to check */
        SnNameEvent(f, STEPNET_NAME_TLS_SNI, NULL, port, verdict, STEPNET_REASON_NO_NAME);
        SnGiveUp(io, out, f, enforce);
        return;
    }
    if (r == SN_MALFORMED) {
        SnNameEvent(f, STEPNET_NAME_TLS_SNI, NULL, port, verdict, STEPNET_REASON_UNSUPPORTED);
        SnGiveUp(io, out, f, enforce);
        return;
    }
    BOOLEAN allowed;
    LONG gen = SnPolicyGen();
    UINT32 reason = SnTargetReason(name, port, mode, &allowed);
    BOOLEAN drop = SnShouldDrop(mode, allowed);
    /* inside a tunnel the CONNECT event already named an allowed target: report the TLS
     * name only when it decides something or differs from it */
    if (drop || !f->TunnelSni || !f->HasName || strcmp(f->Name, name) != 0) {
        SnNameEvent(f, STEPNET_NAME_TLS_SNI, name, port, drop ? STEPNET_VERDICT_BLOCKED : STEPNET_VERDICT_ALLOWED,
                    reason);
    }
    if (drop) {
        SnDropConnection(io, out, f);
        return;
    }
    /* inside a tunnel the CONNECT target stays recorded; the TLS name is the second name */
    UINT32 late;
    if (!SnRecordName(f, f->TunnelSni && f->HasName, STEPNET_NAME_TLS_SNI, name, port, gen, &late)) {
        SnNameEvent(f, STEPNET_NAME_TLS_SNI, name, port, STEPNET_VERDICT_BLOCKED, late);
        SnDropConnection(io, out, f);
        return;
    }
    SnAllowConnection(io, out, f);
}

static UINT32 SnBe16(const UINT8 *p) { return ((UINT32)p[0] << 8) | p[1]; }

/* Denylist verdict for a DNS query name (only Port 0 entries apply). */
static UINT32 SnDnsReason(const char *name, BOOLEAN *block) {
    KIRQL irql = ExAcquireSpinLockShared(&gPolicyLock);
    UINT32 reason = SnDenyReasonLocked(name, 0, block);
    ExReleaseSpinLockShared(&gPolicyLock, irql);
    return reason;
}

/* One DNS-over-TCP message (2-byte length + query). Unreadable: step aside (denylist). */
static void SnHandleDnsTcp(SN_FLOW *f, const UINT8 *buf, SIZE_T have, FWPS_STREAM_CALLOUT_IO_PACKET0 *io,
                           FWPS_CLASSIFY_OUT0 *out) {
    if (SnModeNow() != STEPNET_MODE_DENYLIST) {
        SnAllowConnection(io, out, f);
        return;
    }
    SIZE_T want = have < 2 ? 2 : 2 + (SIZE_T)SnBe16(buf);
    /* The header and question come first: a message longer than we read is
     * judged on its first SN_MAX_INSPECT bytes and the rest is passed unread. */
    SIZE_T need = want <= SN_MAX_INSPECT ? want : SN_MAX_INSPECT;
    if (have < need) {
        if (!SnNeedMore(io, out, have, need)) {
            return;
        }
        SnAllowConnection(io, out, f); /* the flow is ending */
        return;
    }
    char name[SN_MAX_NAME + 1];
    sn_u16 qtype;
    sn_size qend;
    if (sn_parse_dns_query(buf + 2, need - 2, name, &qtype, &qend) != SN_OK) {
        /* Not a plain query (zone transfer, update, garbage): pass this one
         * message only. Stepping aside for the whole connection would let a
         * client switch off inspection with one odd message. */
        SnPermitBytes(io, out, need);
        f->SkipBytes = want - need;
        return;
    }
    InterlockedIncrement64((LONG64 *)&gStats.DnsQueries);
    BOOLEAN block;
    UINT32 reason = SnDnsReason(name, &block);
    SnNameEvent(f, STEPNET_NAME_DNS_TCP, name, qtype, block ? STEPNET_VERDICT_BLOCKED : STEPNET_VERDICT_ALLOWED,
                reason);
    if (block) {
        InterlockedIncrement64((LONG64 *)&gStats.DnsBlocked);
        SnDropConnection(io, out, f);
        return;
    }
    SnPermitBytes(io, out, need); /* the next message comes in the next classify */
    f->SkipBytes = want - need;   /* the unread tail of a long message */
}

/* Passes request body bytes (Content-Length or chunked). Returns TRUE if it set the output. */
static BOOLEAN SnHandleBody(SN_FLOW *f, FWPS_STREAM_DATA0 *sd, SIZE_T len, FWPS_STREAM_CALLOUT_IO_PACKET0 *io,
                            FWPS_CLASSIFY_OUT0 *out) {
    if (f->SkipBytes > 0) {
        SIZE_T n = (UINT64)len < f->SkipBytes ? len : (SIZE_T)f->SkipBytes;
        f->SkipBytes -= n;
        SnPermitBytes(io, out, n);
        return TRUE;
    }
    if (!f->InChunked) {
        return FALSE;
    }
    UINT64 left = sn_chunk_data_left(&f->Chunk);
    if (left > 0) {
        /* chunk payload: pass without copying */
        SIZE_T n = (UINT64)len < left ? len : (SIZE_T)left;
        sn_chunk_skip(&f->Chunk, n);
        SnPermitBytes(io, out, n);
        return TRUE;
    }
    /* chunk size lines / trailers: small, read them */
    SIZE_T copied = 0;
    FwpsCopyStreamDataToBuffer0(sd, f->Buf, len < SN_MAX_INSPECT ? len : SN_MAX_INSPECT, &copied);
    sn_size used = 0;
    sn_result r = sn_chunk_consume(&f->Chunk, f->Buf, copied, &used);
    if (r == SN_MALFORMED) {
        BOOLEAN enforce = SnEnforcing(f->Kind, SnModeNow());
        SnNameEvent(f, f->Kind == SN_KIND_PROXY ? STEPNET_NAME_PROXY_OPAQUE : STEPNET_NAME_HTTP_HOST, NULL, 0,
                    enforce ? STEPNET_VERDICT_BLOCKED : STEPNET_VERDICT_ALLOWED, STEPNET_REASON_UNSUPPORTED);
        SnGiveUp(io, out, f, enforce);
        return TRUE;
    }
    if (r == SN_OK) {
        f->InChunked = FALSE; /* body ended: the next bytes are the next request */
    }
    if (used == 0) {
        /* defensive: never return without progress */
        SnGiveUp(io, out, f, SnEnforcing(f->Kind, SnModeNow()));
        return TRUE;
    }
    SnPermitBytes(io, out, used);
    return TRUE;
}

static void NTAPI SnClassifyStream(const FWPS_INCOMING_VALUES0 *inFixed, const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
                                   void *layerData, const void *classifyContext, const FWPS_FILTER3 *filter,
                                   UINT64 flowContext, FWPS_CLASSIFY_OUT0 *out) {
    UNREFERENCED_PARAMETER(inFixed);
    UNREFERENCED_PARAMETER(inMeta);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);

    /* FWPS_RIGHT_ACTION_WRITE has no meaning at the stream layer */
    FWPS_STREAM_CALLOUT_IO_PACKET0 *io = (FWPS_STREAM_CALLOUT_IO_PACKET0 *)layerData;
    if (io == NULL || io->streamData == NULL) {
        out->actionType = FWP_ACTION_PERMIT;
        return;
    }
    FWPS_STREAM_DATA0 *sd = io->streamData;
    SIZE_T len = sd->dataLength;
    io->countBytesRequired = 0;
    SN_FLOW *f = (SN_FLOW *)(ULONG_PTR)flowContext;
    if (f == NULL) {
        SnAllowConnection(io, out, NULL);
        return;
    }
    SnFlowRef(f);

    if (f->State == SN_ST_DONE) {
        SnAllowConnection(io, out, f);
        goto done;
    }
    if (len == 0) {
        SnPermitBytes(io, out, len);
        goto done;
    }
    if (io->missedBytes != 0) {
        /* a higher filter removed bytes: our view of the stream is incomplete */
        BOOLEAN enforce = SnEnforcing(f->Kind, SnModeNow());
        SnNameEvent(f,
                    f->Kind == SN_KIND_TLS   ? STEPNET_NAME_TLS_SNI
                    : f->Kind == SN_KIND_DNS ? STEPNET_NAME_DNS_TCP
                                             : STEPNET_NAME_PROXY_OPAQUE,
                    NULL, 0,
                    enforce ? STEPNET_VERDICT_BLOCKED : STEPNET_VERDICT_ALLOWED, STEPNET_REASON_UNSUPPORTED);
        SnGiveUp(io, out, f, enforce);
        goto done;
    }

    if (!(sd->flags & FWPS_STREAM_FLAG_SEND)) {
        /* inbound: only the proxy's answer to CONNECT matters */
        if (f->Kind == SN_KIND_PROXY && f->State == SN_ST_WAIT_RESPONSE) {
            UINT8 head[16];
            SIZE_T copied = 0;
            FwpsCopyStreamDataToBuffer0(sd, head, len < sizeof(head) ? len : sizeof(head), &copied);
            int status = 0;
            sn_result r = sn_parse_http_status(head, copied, &status);
            if (r == SN_NEED_MORE) {
                if (!SnNeedMore(io, out, copied, 12)) {
                    goto done;
                }
                r = SN_MALFORMED;
            }
            if (r == SN_OK && status >= 200 && status < 300) {
                if (f->TunnelSni) {
                    /* tunnel is open: its first client bytes are the TLS ClientHello */
                    f->Kind = SN_KIND_TLS;
                    f->State = SN_ST_REQUEST;
                    SnPermitBytes(io, out, len);
                    goto done;
                }
                SnAllowConnection(io, out, f); /* tunnel is open: the rest is end-to-end */
                goto done;
            }
            if (r == SN_OK) {
                f->State = SN_ST_REQUEST; /* 407 / 403 / ...: the next request is checked again */
                SnPermitBytes(io, out, len);
                goto done;
            }
            /* not an HTTP answer (e.g. the rest of an earlier response body) */
            SnGiveUp(io, out, f, SnEnforcing(f->Kind, SnModeNow()));
            goto done;
        }
        SnPermitBytes(io, out, len);
        goto done;
    }

    /* outbound */
    if (f->Buf == NULL) {
        f->Buf = (UINT8 *)ExAllocatePoolZero(NonPagedPoolNx, SN_MAX_INSPECT, SN_TAG);
        if (f->Buf == NULL) {
            BOOLEAN enforce = SnEnforcing(f->Kind, SnModeNow());
            SnNameEvent(f, STEPNET_NAME_NONE, NULL, 0, enforce ? STEPNET_VERDICT_BLOCKED : STEPNET_VERDICT_ALLOWED,
                        STEPNET_REASON_CAPACITY);
            SnGiveUp(io, out, f, enforce);
            goto done;
        }
    }
    if (SnHandleBody(f, sd, len, io, out)) {
        goto done;
    }
    SIZE_T copied = 0;
    FwpsCopyStreamDataToBuffer0(sd, f->Buf, len < SN_MAX_INSPECT ? len : SN_MAX_INSPECT, &copied);
    if (f->Kind == SN_KIND_TLS) {
        SnHandleTls(f, f->Buf, copied, io, out);
    } else if (f->Kind == SN_KIND_DNS) {
        SnHandleDnsTcp(f, f->Buf, copied, io, out);
    } else {
        SnHandleRequest(f, f->Buf, copied, io, out);
    }

done:
    if (f->State == SN_ST_DONE && f->Buf != NULL) {
        /* inspection is over for this flow (classify is serialized per flow) */
        ExFreePoolWithTag(f->Buf, SN_TAG);
        f->Buf = NULL;
    }
    SnFlowDeref(f);
}

/* ----------------------------------------------------- DATAGRAM_DATA ---- */

static UINT16 SnChecksum(UINT32 sum, const UINT8 *p, SIZE_T n) {
    for (SIZE_T i = 0; i + 1 < n; i += 2) {
        sum += ((UINT32)p[i] << 8) | p[i + 1];
    }
    if (n & 1) {
        sum += (UINT32)p[n - 1] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (UINT16)~sum;
}

static UINT32 SnSum(const UINT8 *p, SIZE_T n) {
    UINT32 sum = 0;
    for (SIZE_T i = 0; i + 1 < n; i += 2) {
        sum += ((UINT32)p[i] << 8) | p[i + 1];
    }
    return sum;
}

static void SnPut16(UINT8 *p, UINT32 v) {
    p[0] = (UINT8)(v >> 8);
    p[1] = (UINT8)v;
}

static void NTAPI SnInjectComplete(void *context, NET_BUFFER_LIST *nbl, BOOLEAN dispatchLevel) {
    UNREFERENCED_PARAMETER(dispatchLevel);
    PMDL mdl = NET_BUFFER_FIRST_MDL(NET_BUFFER_LIST_FIRST_NB(nbl));
    FwpsFreeNetBufferList0(nbl);
    if (mdl) {
        IoFreeMdl(mdl);
    }
    ExFreePoolWithTag(context, SN_TAG);
    InterlockedDecrement(&gPendingInjections);
}

/* What the datagram callout knows about the query it is answering. */
typedef struct _SN_DGRAM {
    UINT16 Family;
    UINT8 Local[16];
    UINT8 Remote[16];
    UINT16 LocalPort;
    UINT16 RemotePort;
    UINT32 Direction;
    IF_INDEX IfIndex;
    IF_INDEX SubIfIndex;
    COMPARTMENT_ID Compartment;
    UINT64 Pid;
} SN_DGRAM;

/*
 * Answers the query with NXDOMAIN as if the server had: an IP + UDP + DNS packet from
 * the server to the asking socket, indicated on the receive path of the interface the
 * query was leaving on. Checksums are computed (nothing offloads them for us).
 */
static NTSTATUS SnInjectNxdomain(const SN_DGRAM *g, const UINT8 *query, sn_size qend) {
    if (gInjection == NULL || gNblPool == NULL) {
        return STATUS_DEVICE_NOT_READY;
    }
    BOOLEAN v6 = g->Family == STEPNET_FAMILY_V6;
    SIZE_T ipLen = v6 ? 40 : 20;
    SIZE_T total = ipLen + 8 + qend;
    UINT8 *pkt = (UINT8 *)ExAllocatePoolZero(NonPagedPoolNx, total, SN_TAG);
    if (pkt == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    UINT8 *udp = pkt + ipLen;
    SIZE_T dnsLen = sn_build_dns_nxdomain(query, qend, udp + 8, qend);
    if (dnsLen == 0) {
        ExFreePoolWithTag(pkt, SN_TAG);
        return STATUS_INVALID_PARAMETER;
    }
    UINT32 udpLen = (UINT32)(8 + dnsLen);
    SnPut16(udp, g->RemotePort);
    SnPut16(udp + 2, g->LocalPort);
    SnPut16(udp + 4, udpLen);
    UINT32 pseudo;
    if (v6) {
        pkt[0] = 0x60;
        SnPut16(pkt + 4, udpLen);
        pkt[6] = 17;
        pkt[7] = 64;
        RtlCopyMemory(pkt + 8, g->Remote, 16);
        RtlCopyMemory(pkt + 24, g->Local, 16);
        pseudo = SnSum(pkt + 8, 32) + udpLen + 17;
    } else {
        pkt[0] = 0x45;
        SnPut16(pkt + 2, (UINT32)total);
        pkt[8] = 128;
        pkt[9] = 17;
        RtlCopyMemory(pkt + 12, g->Remote, 4);
        RtlCopyMemory(pkt + 16, g->Local, 4);
        SnPut16(pkt + 10, SnChecksum(0, pkt, 20));
        pseudo = SnSum(pkt + 12, 8) + udpLen + 17;
    }
    UINT16 cs = SnChecksum(pseudo, udp, udpLen);
    SnPut16(udp + 6, cs == 0 ? 0xFFFF : cs);

    PMDL mdl = IoAllocateMdl(pkt, (ULONG)total, FALSE, FALSE, NULL);
    if (mdl == NULL) {
        ExFreePoolWithTag(pkt, SN_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    MmBuildMdlForNonPagedPool(mdl);
    NET_BUFFER_LIST *nbl = NULL;
    NTSTATUS st = FwpsAllocateNetBufferAndNetBufferList0(gNblPool, 0, 0, mdl, 0, total, &nbl);
    if (!NT_SUCCESS(st)) {
        IoFreeMdl(mdl);
        ExFreePoolWithTag(pkt, SN_TAG);
        return st;
    }
    InterlockedIncrement(&gPendingInjections);
    st = FwpsInjectTransportReceiveAsync0(gInjection, NULL, NULL, 0, (ADDRESS_FAMILY)g->Family, g->Compartment,
                                          g->IfIndex, g->SubIfIndex, nbl, SnInjectComplete, pkt);
    if (!NT_SUCCESS(st)) {
        FwpsFreeNetBufferList0(nbl);
        IoFreeMdl(mdl);
        ExFreePoolWithTag(pkt, SN_TAG);
        InterlockedDecrement(&gPendingInjections);
    }
    return st;
}

static void SnDnsEvent(const SN_DGRAM *g, const char *name, UINT16 qtype, BOOLEAN blocked, UINT32 reason) {
    STEPNET_EVENT *ev = (STEPNET_EVENT *)ExAllocatePoolZero(NonPagedPoolNx, sizeof(STEPNET_EVENT), SN_TAG);
    if (ev == NULL) {
        InterlockedIncrement64((LONG64 *)&gStats.EventsDropped);
        return;
    }
    ev->Type = STEPNET_EVENT_NAME;
    ev->Verdict = blocked ? STEPNET_VERDICT_BLOCKED : STEPNET_VERDICT_ALLOWED;
    ev->Reason = reason;
    ev->Pid = g->Pid;
    SnFillTime(ev);
    ev->Family = g->Family;
    ev->Protocol = 17;
    ev->RemotePort = g->RemotePort;
    ev->LocalPort = g->LocalPort;
    RtlCopyMemory(ev->RemoteAddr, g->Remote, 16);
    ev->TargetPort = qtype;
    ev->NameKind = STEPNET_NAME_DNS;
    RtlStringCchCopyA(ev->Name, STEPNET_NAME_LEN, name);
    InterlockedIncrement64((LONG64 *)&gStats.NameEvents);
    if (blocked) {
        InterlockedIncrement64((LONG64 *)&gStats.Blocks);
    }
    SnPushEvent(ev);
    ExFreePoolWithTag(ev, SN_TAG);
}

static void SnReadDgram(const FWPS_INCOMING_VALUES0 *in, const FWPS_INCOMING_METADATA_VALUES0 *meta, SN_DGRAM *g) {
    RtlZeroMemory(g, sizeof(*g));
    const FWPS_INCOMING_VALUE0 *v = in->incomingValue;
    if (in->layerId == FWPS_LAYER_DATAGRAM_DATA_V4) {
        g->Family = STEPNET_FAMILY_V4;
        UINT32 l = v[FWPS_FIELD_DATAGRAM_DATA_V4_IP_LOCAL_ADDRESS].value.uint32;
        UINT32 r = v[FWPS_FIELD_DATAGRAM_DATA_V4_IP_REMOTE_ADDRESS].value.uint32;
        for (int i = 0; i < 4; i++) {
            g->Local[i] = (UINT8)(l >> (24 - 8 * i));
            g->Remote[i] = (UINT8)(r >> (24 - 8 * i));
        }
        g->LocalPort = v[FWPS_FIELD_DATAGRAM_DATA_V4_IP_LOCAL_PORT].value.uint16;
        g->RemotePort = v[FWPS_FIELD_DATAGRAM_DATA_V4_IP_REMOTE_PORT].value.uint16;
        g->Direction = v[FWPS_FIELD_DATAGRAM_DATA_V4_DIRECTION].value.uint32;
        g->IfIndex = v[FWPS_FIELD_DATAGRAM_DATA_V4_INTERFACE_INDEX].value.uint32;
        g->SubIfIndex = v[FWPS_FIELD_DATAGRAM_DATA_V4_SUB_INTERFACE_INDEX].value.uint32;
    } else {
        g->Family = STEPNET_FAMILY_V6;
        if (v[FWPS_FIELD_DATAGRAM_DATA_V6_IP_LOCAL_ADDRESS].value.byteArray16) {
            RtlCopyMemory(g->Local, v[FWPS_FIELD_DATAGRAM_DATA_V6_IP_LOCAL_ADDRESS].value.byteArray16->byteArray16, 16);
        }
        if (v[FWPS_FIELD_DATAGRAM_DATA_V6_IP_REMOTE_ADDRESS].value.byteArray16) {
            RtlCopyMemory(g->Remote, v[FWPS_FIELD_DATAGRAM_DATA_V6_IP_REMOTE_ADDRESS].value.byteArray16->byteArray16,
                          16);
        }
        g->LocalPort = v[FWPS_FIELD_DATAGRAM_DATA_V6_IP_LOCAL_PORT].value.uint16;
        g->RemotePort = v[FWPS_FIELD_DATAGRAM_DATA_V6_IP_REMOTE_PORT].value.uint16;
        g->Direction = v[FWPS_FIELD_DATAGRAM_DATA_V6_DIRECTION].value.uint32;
        g->IfIndex = v[FWPS_FIELD_DATAGRAM_DATA_V6_INTERFACE_INDEX].value.uint32;
        g->SubIfIndex = v[FWPS_FIELD_DATAGRAM_DATA_V6_SUB_INTERFACE_INDEX].value.uint32;
    }
    g->Compartment = FWPS_IS_METADATA_FIELD_PRESENT(meta, FWPS_METADATA_FIELD_COMPARTMENT_ID)
                         ? (COMPARTMENT_ID)meta->compartmentId
                         : UNSPECIFIED_COMPARTMENT_ID;
    g->Pid = FWPS_IS_METADATA_FIELD_PRESENT(meta, FWPS_METADATA_FIELD_PROCESS_ID) ? meta->processId : 0;
}

/*
 * Outbound UDP to port 53. Every datagram in the list is read; if any carries a
 * blocked name the whole list is absorbed (DNS sends one query per datagram) and
 * each blocked query gets its NXDOMAIN. Anything we cannot parse passes.
 */
/* Reads the DNS question of one outbound datagram. *q points at the DNS message
 * (in storage, in the NET_BUFFER, or in *full, a pool copy the caller frees). */
static BOOLEAN SnDgramQuestion(NET_BUFFER *nb, const SN_DGRAM *g, UINT8 *storage, UINT8 **full, const UINT8 **q,
                               char *name, sn_u16 *qtype, sn_size *qend) {
    *full = NULL;
    ULONG len = NET_BUFFER_DATA_LENGTH(nb);
    ULONG peek = len < SN_DNS_PEEK ? len : SN_DNS_PEEK;
    const UINT8 *p = peek ? (const UINT8 *)NdisGetDataBuffer(nb, peek, storage, 1, 0) : NULL;
    if (p == NULL) {
        return FALSE;
    }
    /* outbound data normally starts at the UDP header; accept either layout */
    ULONG off = 0;
    if (peek >= 8 && SnBe16(p + 2) == g->RemotePort && SnBe16(p + 4) == len) {
        off = 8;
    }
    sn_result r = sn_parse_dns_query(p + off, peek - off, name, qtype, qend);
    if (r != SN_OK && len > peek) {
        /* A compression pointer past the bytes we peeked (a crafted question; real
         * clients do not compress it): read the whole datagram and parse again. */
        *full = (UINT8 *)ExAllocatePoolZero(NonPagedPoolNx, len, SN_TAG);
        const UINT8 *whole = *full ? (const UINT8 *)NdisGetDataBuffer(nb, len, *full, 1, 0) : NULL;
        if (whole != NULL) {
            p = whole;
            r = sn_parse_dns_query(p + off, len - off, name, qtype, qend);
        }
    }
    if (r != SN_OK) {
        if (*full) {
            ExFreePoolWithTag(*full, SN_TAG);
            *full = NULL;
        }
        return FALSE;
    }
    *q = p + off;
    return TRUE;
}

static void NTAPI SnClassifyDatagram(const FWPS_INCOMING_VALUES0 *inFixed, const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
                                     void *layerData, const void *classifyContext, const FWPS_FILTER3 *filter,
                                     UINT64 flowContext, FWPS_CLASSIFY_OUT0 *out) {
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!(out->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }
    out->actionType = FWP_ACTION_PERMIT;
    NET_BUFFER_LIST *nbl = (NET_BUFFER_LIST *)layerData;
    if (nbl == NULL || gUnloading) {
        return;
    }
    if (gInjection != NULL) {
        FWPS_PACKET_INJECTION_STATE is = FwpsQueryPacketInjectionState0(gInjection, nbl, NULL);
        if (is == FWPS_PACKET_INJECTED_BY_SELF || is == FWPS_PACKET_PREVIOUSLY_INJECTED_BY_SELF) {
            return;
        }
    }
    SN_DGRAM g;
    SnReadDgram(inFixed, inMeta, &g);
    if (g.Direction != FWP_DIRECTION_OUTBOUND || g.RemotePort != 53) {
        return;
    }
    BOOLEAN expired;
    KIRQL irql = ExAcquireSpinLockShared(&gPolicyLock);
    BOOLEAN active = SnEffectiveModeLocked(&expired) == STEPNET_MODE_DENYLIST && (gFlags & STEPNET_FLAG_INSPECT_DNS) &&
                     SnDenyNameCountLocked() > 0 && !(gAgentPid != 0 && g.Pid == gAgentPid);
    ExReleaseSpinLockShared(&gPolicyLock, irql);
    if (!active) {
        return;
    }

    /* One NBL can carry several datagrams (a batched send). The verdict is per NBL,
     * so when one query in it is blocked the whole NBL is dropped: the allowed
     * queries sent with it are reported as dropped (BATCH_DROPPED) and counted,
     * never as allowed. Seen first, so their events are right. */
    BOOLEAN batchBlock = FALSE;
    NET_BUFFER *first = NET_BUFFER_LIST_FIRST_NB(nbl);
    if (first != NULL && NET_BUFFER_NEXT_NB(first) != NULL) {
        for (NET_BUFFER *nb = first; nb != NULL && !batchBlock; nb = NET_BUFFER_NEXT_NB(nb)) {
            UINT8 storage[SN_DNS_PEEK];
            UINT8 *full;
            const UINT8 *q;
            char name[SN_MAX_NAME + 1];
            sn_u16 qtype;
            sn_size qend;
            if (SnDgramQuestion(nb, &g, storage, &full, &q, name, &qtype, &qend)) {
                (void)SnDnsReason(name, &batchBlock);
                if (full) {
                    ExFreePoolWithTag(full, SN_TAG);
                }
            }
        }
    }

    BOOLEAN absorb = FALSE;
    for (NET_BUFFER *nb = first; nb != NULL; nb = NET_BUFFER_NEXT_NB(nb)) {
        UINT8 storage[SN_DNS_PEEK];
        UINT8 *full;
        const UINT8 *q;
        char name[SN_MAX_NAME + 1];
        sn_u16 qtype;
        sn_size qend;
        if (!SnDgramQuestion(nb, &g, storage, &full, &q, name, &qtype, &qend)) {
            continue;
        }
        InterlockedIncrement64((LONG64 *)&gStats.DnsQueries);
        BOOLEAN block;
        UINT32 reason = SnDnsReason(name, &block);
        if (block) {
            absorb = TRUE;
            InterlockedIncrement64((LONG64 *)&gStats.DnsBlocked);
            /* if the answer cannot be sent the query is still dropped: the client times out
             * (also for a compressed question, which a copied answer could not carry) */
            if (!sn_dns_question_compressed(q, qend)) {
                (void)SnInjectNxdomain(&g, q, qend);
            }
            SnDnsEvent(&g, name, qtype, TRUE, reason);
        } else if (batchBlock) {
            InterlockedIncrement64((LONG64 *)&gStats.DnsBatchDropped);
            SnDnsEvent(&g, name, qtype, TRUE, STEPNET_REASON_BATCH_DROPPED);
        } else {
            SnDnsEvent(&g, name, qtype, FALSE, reason);
        }
        if (full) {
            ExFreePoolWithTag(full, SN_TAG);
        }
    }
    if (absorb || batchBlock) {
        out->actionType = FWP_ACTION_BLOCK;
        out->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
        out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }
}

static NTSTATUS NTAPI SnNotify(FWPS_CALLOUT_NOTIFY_TYPE type, const GUID *filterKey, FWPS_FILTER3 *filter) {
    UNREFERENCED_PARAMETER(type);
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------ registration ---- */

static NTSTATUS SnRegisterCallout(int idx, const GUID *key, const GUID *layer, FWPS_CALLOUT_CLASSIFY_FN3 classify,
                                  FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN0 flowDelete, UINT32 flags, const wchar_t *name) {
    FWPS_CALLOUT3 sc = {0};
    sc.calloutKey = *key;
    sc.classifyFn = classify;
    sc.notifyFn = SnNotify;
    sc.flowDeleteFn = flowDelete;
    sc.flags = flags;
    NTSTATUS st = FwpsCalloutRegister3(gDevice, &sc, &gCalloutIds[idx]);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    gCalloutRegistered[idx] = TRUE;

    FWPM_CALLOUT0 mc = {0};
    mc.calloutKey = *key;
    mc.displayData.name = (wchar_t *)name;
    mc.displayData.description = L"StepSecurity network callout";
    mc.applicableLayer = *layer;
    return FwpmCalloutAdd0(gEngine, &mc, NULL, NULL);
}

static NTSTATUS SnAddFilter(const GUID *layer, const GUID *callout, FWP_ACTION_TYPE action, UINT32 flags,
                            FWPM_FILTER_CONDITION0 *conds, UINT32 ncond, const wchar_t *name) {
    FWPM_FILTER0 f = {0};
    f.displayData.name = (wchar_t *)name;
    f.displayData.description = L"StepSecurity network filter";
    f.layerKey = *layer;
    f.subLayerKey = SN_SUBLAYER;
    f.weight.type = FWP_EMPTY;
    f.action.type = action;
    f.action.calloutKey = *callout;
    f.flags = flags;
    f.filterCondition = conds;
    f.numFilterConditions = ncond;
    return FwpmFilterAdd0(gEngine, &f, NULL, NULL);
}

static NTSTATUS SnRegisterWfp(void) {
    FWPM_SESSION0 session = {0};
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = L"StepSecurity network driver";
    NTSTATUS st = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &gEngine);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    st = FwpmTransactionBegin0(gEngine, 0);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    FWPM_SUBLAYER0 sl = {0};
    sl.subLayerKey = SN_SUBLAYER;
    sl.displayData.name = L"StepSecurity network sublayer";
    sl.weight = 0x8000;
    st = FwpmSubLayerAdd0(gEngine, &sl, NULL);

#define SN_TRY(x)                                                                                                      \
    if (NT_SUCCESS(st)) {                                                                                              \
        st = (x);                                                                                                      \
    }
    SN_TRY(SnRegisterCallout(0, &SN_CALLOUT_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V4, SnClassifyConnect, NULL, 0,
                             L"StepSecurity connect v4"));
    SN_TRY(SnRegisterCallout(1, &SN_CALLOUT_CONNECT_V6, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, SnClassifyConnect, NULL, 0,
                             L"StepSecurity connect v6"));
    SN_TRY(SnRegisterCallout(2, &SN_CALLOUT_FLOW_V4, &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4, SnClassifyFlow, NULL, 0,
                             L"StepSecurity flow v4"));
    SN_TRY(SnRegisterCallout(3, &SN_CALLOUT_FLOW_V6, &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6, SnClassifyFlow, NULL, 0,
                             L"StepSecurity flow v6"));
    SN_TRY(SnRegisterCallout(4, &SN_CALLOUT_STREAM_V4, &FWPM_LAYER_STREAM_V4, SnClassifyStream, SnFlowDelete,
                             FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW, L"StepSecurity stream v4"));
    SN_TRY(SnRegisterCallout(5, &SN_CALLOUT_STREAM_V6, &FWPM_LAYER_STREAM_V6, SnClassifyStream, SnFlowDelete,
                             FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW, L"StepSecurity stream v6"));
    SN_TRY(SnRegisterCallout(6, &SN_CALLOUT_DGRAM_V4, &FWPM_LAYER_DATAGRAM_DATA_V4, SnClassifyDatagram, NULL, 0,
                             L"StepSecurity DNS v4"));
    SN_TRY(SnRegisterCallout(7, &SN_CALLOUT_DGRAM_V6, &FWPM_LAYER_DATAGRAM_DATA_V6, SnClassifyDatagram, NULL, 0,
                             L"StepSecurity DNS v6"));

    /* ALE connect: everything except loopback; if our callout ever goes away, permit */
    FWPM_FILTER_CONDITION0 notLoopback = {0};
    notLoopback.fieldKey = FWPM_CONDITION_FLAGS;
    notLoopback.matchType = FWP_MATCH_FLAGS_NONE_SET;
    notLoopback.conditionValue.type = FWP_UINT32;
    notLoopback.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
    SN_TRY(SnAddFilter(&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &SN_CALLOUT_CONNECT_V4, FWP_ACTION_CALLOUT_TERMINATING,
                       FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED, &notLoopback, 1, L"StepSecurity connect v4"));
    SN_TRY(SnAddFilter(&FWPM_LAYER_ALE_AUTH_CONNECT_V6, &SN_CALLOUT_CONNECT_V6, FWP_ACTION_CALLOUT_TERMINATING,
                       FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED, &notLoopback, 1, L"StepSecurity connect v6"));

    /* flow established: outbound TCP (loopback included: a proxy can be local) */
    FWPM_FILTER_CONDITION0 tcp[2] = {0};
    tcp[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    tcp[0].matchType = FWP_MATCH_EQUAL;
    tcp[0].conditionValue.type = FWP_UINT8;
    tcp[0].conditionValue.uint8 = 6;
    tcp[1].fieldKey = FWPM_CONDITION_DIRECTION;
    tcp[1].matchType = FWP_MATCH_EQUAL;
    tcp[1].conditionValue.type = FWP_UINT32;
    tcp[1].conditionValue.uint32 = FWP_DIRECTION_OUTBOUND;
    SN_TRY(SnAddFilter(&FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4, &SN_CALLOUT_FLOW_V4, FWP_ACTION_CALLOUT_INSPECTION, 0, tcp,
                       2, L"StepSecurity flow v4"));
    SN_TRY(SnAddFilter(&FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6, &SN_CALLOUT_FLOW_V6, FWP_ACTION_CALLOUT_INSPECTION, 0, tcp,
                       2, L"StepSecurity flow v6"));

    /* stream: no conditions; only flows that got a context reach the callout.
     * FWP_ACTION_CALLOUT_UNKNOWN is required for FWPS_STREAM_ACTION_DROP_CONNECTION. */
    SN_TRY(SnAddFilter(&FWPM_LAYER_STREAM_V4, &SN_CALLOUT_STREAM_V4, FWP_ACTION_CALLOUT_UNKNOWN, 0, NULL, 0,
                       L"StepSecurity stream v4"));
    SN_TRY(SnAddFilter(&FWPM_LAYER_STREAM_V6, &SN_CALLOUT_STREAM_V6, FWP_ACTION_CALLOUT_UNKNOWN, 0, NULL, 0,
                       L"StepSecurity stream v6"));

    /* datagram data: outbound UDP to port 53, not loopback. The callout returns at
     * once unless denylist + INSPECT_DNS is on. */
    FWPM_FILTER_CONDITION0 dns[4] = {0};
    dns[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    dns[0].matchType = FWP_MATCH_EQUAL;
    dns[0].conditionValue.type = FWP_UINT8;
    dns[0].conditionValue.uint8 = 17;
    dns[1].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    dns[1].matchType = FWP_MATCH_EQUAL;
    dns[1].conditionValue.type = FWP_UINT16;
    dns[1].conditionValue.uint16 = 53;
    dns[2].fieldKey = FWPM_CONDITION_DIRECTION;
    dns[2].matchType = FWP_MATCH_EQUAL;
    dns[2].conditionValue.type = FWP_UINT32;
    dns[2].conditionValue.uint32 = FWP_DIRECTION_OUTBOUND;
    dns[3] = notLoopback;
    SN_TRY(SnAddFilter(&FWPM_LAYER_DATAGRAM_DATA_V4, &SN_CALLOUT_DGRAM_V4, FWP_ACTION_CALLOUT_TERMINATING,
                       FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED, dns, 4, L"StepSecurity DNS v4"));
    SN_TRY(SnAddFilter(&FWPM_LAYER_DATAGRAM_DATA_V6, &SN_CALLOUT_DGRAM_V6, FWP_ACTION_CALLOUT_TERMINATING,
                       FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED, dns, 4, L"StepSecurity DNS v6"));
#undef SN_TRY

    if (NT_SUCCESS(st)) {
        st = FwpmTransactionCommit0(gEngine);
    } else {
        FwpmTransactionAbort0(gEngine);
    }
    return st;
}

/*
 * Teardown, in the order Microsoft requires:
 *  1. stop new associations (gUnloading under gFlowLock);
 *  2. remove every flow context and wait until every flowDeleteFn ran, so no
 *     stream is left waiting for data (NEED_MORE_DATA) on our callout;
 *  3. only then delete the filters (close the dynamic session);
 *  4. unregister callouts, retrying until it succeeds.
 * DriverUnload cannot fail, so the waits are unbounded: returning early would
 * leave WFP calling into freed memory.
 */
static void SnSweepFlows(void) {
    LARGE_INTEGER wait;
    wait.QuadPart = -10 * 1000 * 10; /* 10 ms */
    for (;;) {
        UINT64 ids[64];
        UINT16 layers[64];
        UINT32 callouts[64];
        SN_FLOW *flows[64];
        int n = 0;
        KLOCK_QUEUE_HANDLE lh;
        KeAcquireInStackQueuedSpinLock(&gFlowLock, &lh);
        InterlockedExchange(&gUnloading, 1);
        for (PLIST_ENTRY e = gFlows.Flink; e != &gFlows && n < 64; e = e->Flink) {
            SN_FLOW *f = CONTAINING_RECORD(e, SN_FLOW, Link);
            if (f->Removing) {
                continue;
            }
            f->Removing = TRUE;
            ids[n] = f->FlowId;
            layers[n] = f->LayerId;
            callouts[n] = f->CalloutId;
            flows[n] = f;
            n++;
        }
        BOOLEAN empty = IsListEmpty(&gFlows);
        KeReleaseInStackQueuedSpinLock(&lh);
        if (empty) {
            return;
        }
        for (int i = 0; i < n; i++) {
            /* SUCCESS or PENDING: flowDeleteFn runs (now or later) and unlinks the
             * flow. Any other status: the flow is already being deleted by WFP,
             * which also ends in flowDeleteFn. Either way we wait for the list. */
            NTSTATUS st = FwpsFlowRemoveContext0(ids[i], layers[i], callouts[i]);
            UNREFERENCED_PARAMETER(st);
            UNREFERENCED_PARAMETER(flows[i]);
        }
        if (n == 0) {
            KeDelayExecutionThread(KernelMode, FALSE, &wait);
        }
    }
}

static void SnUnregisterCallouts(void) {
    LARGE_INTEGER wait;
    wait.QuadPart = -10 * 1000 * 10; /* 10 ms */
    for (int i = SN_NCALLOUTS - 1; i >= 0; i--) {
        if (!gCalloutRegistered[i]) {
            continue;
        }
        for (;;) {
            NTSTATUS st = FwpsCalloutUnregisterById0(gCalloutIds[i]);
            if (NT_SUCCESS(st) || st == STATUS_FWP_CALLOUT_NOT_FOUND) {
                break;
            }
            /* STATUS_DEVICE_BUSY: a flow still holds a context; sweep again */
            SnSweepFlows();
            KeDelayExecutionThread(KernelMode, FALSE, &wait);
        }
        gCalloutRegistered[i] = FALSE;
    }
}

/* ----------------------------------------------------- policy change ---- */

/*
 * Applies a new policy to connections that are already open:
 *  1. flows we read a name on (SNI / Host / proxy target) and that the policy now
 *     denies are aborted, and reported;
 *  2. a no-op filter is added to and removed from ALE connect: any filter change
 *     there makes Windows re-authorize every open connection through
 *     SnClassifyConnect (FWP_CONDITION_FLAG_IS_REAUTHORIZE), which blocks the ones
 *     whose address is now blocked.
 * PASSIVE_LEVEL (IOCTL).
 */
/* flows visited per hold of gFlowLock (at DISPATCH_LEVEL): each costs a name
 * lookup and a rule search, so a hold stays short whatever the flow count */
#define SN_REAUTH_BATCH 32

static NTSTATUS SnReauthorize(void) {
    /* One pass at a time. A pass visits every flow once: a visited flow is
     * stamped with the pass and moved to the tail, new flows are added to the
     * tail stamped with it, so the list is [not visited][visited] and the pass
     * ends when the head was visited. Between batches the lock is released, so
     * flows may come and go without a cursor to invalidate. */
    ExAcquireFastMutex(&gReauthMutex);
    UINT32 mode = SnModeNow();
    if (mode != STEPNET_MODE_OBSERVE) {
        KLOCK_QUEUE_HANDLE lh;
        KeAcquireInStackQueuedSpinLock(&gFlowLock, &lh);
        ULONG epoch = ++gScanEpoch;
        KeReleaseInStackQueuedSpinLock(&lh);
        BOOLEAN done = FALSE;
        while (!done) {
            SN_FLOW *flows[SN_REAUTH_BATCH];
            UINT32 reasons[SN_REAUTH_BATCH];
            BOOLEAN second[SN_REAUTH_BATCH];
            int n = 0;
            KeAcquireInStackQueuedSpinLock(&gFlowLock, &lh);
            for (int k = 0; k < SN_REAUTH_BATCH; k++) {
                PLIST_ENTRY e = gFlows.Flink;
                if (e == &gFlows) {
                    done = TRUE;
                    break;
                }
                SN_FLOW *f = CONTAINING_RECORD(e, SN_FLOW, Link);
                if (f->Epoch == epoch) {
                    done = TRUE;
                    break;
                }
                f->Epoch = epoch;
                RemoveEntryList(&f->Link);
                InsertTailList(&gFlows, &f->Link);
                if (f->Removing || f->Revoked || (!f->HasName && !f->HasName2)) {
                    continue;
                }
                BOOLEAN allowed = TRUE;
                BOOLEAN two = FALSE;
                UINT32 reason = STEPNET_REASON_NONE;
                if (f->HasName) {
                    reason = SnTargetReason(f->Name, f->NamePort, mode, &allowed);
                }
                if (allowed && f->HasName2) {
                    reason = SnTargetReason(f->Name2, f->Name2Port, mode, &allowed);
                    two = !allowed;
                }
                if (allowed) {
                    continue;
                }
                f->Revoked = TRUE;
                SnFlowRef(f);
                reasons[n] = reason;
                second[n] = two;
                flows[n++] = f;
            }
            KeReleaseInStackQueuedSpinLock(&lh);
            for (int i = 0; i < n; i++) {
                SN_FLOW *g = flows[i];
                FwpsFlowAbort0(g->FlowId);
                if (second[i]) {
                    SnNameEvent(g, g->Name2Kind, g->Name2, g->Name2Port, STEPNET_VERDICT_BLOCKED, reasons[i]);
                } else {
                    SnNameEvent(g, g->NameKind, g->Name, g->NamePort, STEPNET_VERDICT_BLOCKED, reasons[i]);
                }
                SnFlowDeref(g);
            }
        }
    }
    ExReleaseFastMutex(&gReauthMutex);
    /* A short-lived dynamic session of our own (the IOCTL runs in the caller's
     * process; gEngine belongs to DriverEntry's). Closing it deletes the filter,
     * which is a second change. */
    HANDLE eng = NULL;
    FWPM_SESSION0 ses = {0};
    ses.flags = FWPM_SESSION_FLAG_DYNAMIC;
    NTSTATUS st = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &ses, &eng);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    /* Windows re-authorizes only the flows a changed filter can match, so the marker
     * matches every connection. It sits alone in a sublayer of this session: inside
     * a sublayer the first permit or block wins, so a permit in a shared sublayer
     * (e.g. FWPM_SUBLAYER_UNIVERSAL) could hide another product's lower-weight block.
     * Alone in its own sublayer it is only a soft permit, which any block in any
     * other sublayer overrides. Sublayer and filter go when the session closes.
     * (Not SN_SUBLAYER: objects of the driver's dynamic session cannot be used from
     * another session, FWP_E_WRONG_SESSION.) */
    FWPM_SUBLAYER0 sl = {0};
    st = ExUuidCreate(&sl.subLayerKey);
    if (st == RPC_NT_UUID_LOCAL_ONLY) {
        st = STATUS_SUCCESS; /* unique on this machine, which is all we need */
    }
    if (NT_SUCCESS(st)) {
        sl.displayData.name = L"StepSecurity policy change";
        sl.weight = 0;
        st = FwpmSubLayerAdd0(eng, &sl, NULL);
    }
    const GUID *layers[2] = {&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V6};
    for (int i = 0; i < 2 && NT_SUCCESS(st); i++) {
        FWPM_FILTER0 f = {0};
        f.displayData.name = L"StepSecurity policy change";
        f.layerKey = *layers[i];
        f.subLayerKey = sl.subLayerKey;
        f.weight.type = FWP_EMPTY; /* the only filter in its sublayer */
        f.action.type = FWP_ACTION_PERMIT;
        st = FwpmFilterAdd0(eng, &f, NULL, NULL);
    }
    FwpmEngineClose0(eng);
    return st;
}

/* ------------------------------------------------------------ IOCTLs ---- */

static NTSTATUS SnCheckConfig(const STEPNET_CONFIG *c) {
    if (c->Version != STEPNET_PROTOCOL_VERSION) {
        return STATUS_REVISION_MISMATCH;
    }
    if (c->Mode > STEPNET_MODE_DENYLIST || (c->Flags & ~SN_ALL_FLAGS) != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

static void SnSetConfigLocked(const STEPNET_CONFIG *c) {
    gMode = c->Mode;
    gFlags = c->Flags;
    gLeaseMs = c->LeaseMs;
    gAgentPid = c->AgentPid;
    InterlockedExchange64(&gLastHeartbeat, (LONG64)KeQueryInterruptTime());
}

static BOOLEAN SnRulesValid(const STEPNET_RULE *in, ULONG n) {
    for (ULONG i = 0; i < n; i++) {
        if (!sn_rule_entry_valid((const sn_rule_entry *)&in[i])) {
            return FALSE;
        }
    }
    return TRUE;
}

static void SnFreeRuleSet(SN_RULESET *rs) {
    if (rs == NULL) {
        return;
    }
    if (rs->Entries) {
        ExFreePoolWithTag(rs->Entries, SN_TAG);
    }
    ExFreePoolWithTag(rs, SN_TAG);
}

/* A new rule set holding a[0..na) then b[0..nb), validated by the caller. NULL
 * (success) when both are empty. */
static NTSTATUS SnBuildRuleSet(const STEPNET_RULE *a, ULONG na, const STEPNET_RULE *b, ULONG nb, SN_RULESET **out) {
    *out = NULL;
    if (na > STEPNET_MAX_RULES || nb > STEPNET_MAX_RULES - na) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    ULONG n = na + nb;
    if (n == 0) {
        return STATUS_SUCCESS;
    }
    SN_RULESET *rs = (SN_RULESET *)ExAllocatePoolZero(NonPagedPoolNx, sizeof(SN_RULESET), SN_TAG);
    if (rs == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    rs->Entries = (STEPNET_RULE *)ExAllocatePoolZero(NonPagedPoolNx, (SIZE_T)n * sizeof(STEPNET_RULE), SN_TAG);
    if (rs->Entries == NULL) {
        SnFreeRuleSet(rs);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if (na) {
        RtlCopyMemory(rs->Entries, a, (SIZE_T)na * sizeof(STEPNET_RULE));
    }
    if (nb) {
        RtlCopyMemory(rs->Entries + na, b, (SIZE_T)nb * sizeof(STEPNET_RULE));
    }
    sn_ruletab_build(&rs->Tab, (sn_rule_entry *)rs->Entries, n, rs->Groups);
    *out = rs;
    return STATUS_SUCCESS;
}

static BOOLEAN SnNamesValid(const STEPNET_NAME *in, ULONG n) {
    for (ULONG i = 0; i < n; i++) {
        if (!sn_name_entry_valid((const sn_name_entry *)&in[i])) {
            return FALSE;
        }
    }
    return TRUE;
}

/* A new name set (validated by the caller); NULL (success) when n is 0. */
static NTSTATUS SnBuildNameSet(const STEPNET_NAME *in, ULONG n, SN_NAMESET **out) {
    *out = NULL;
    if (n == 0) {
        return STATUS_SUCCESS;
    }
    UINT32 nb = sn_nametab_buckets(n);
    SN_NAMESET *ns = (SN_NAMESET *)ExAllocatePoolZero(NonPagedPoolNx, sizeof(SN_NAMESET), SN_TAG);
    if (ns == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    ns->Entries = (STEPNET_NAME *)ExAllocatePoolZero(NonPagedPoolNx, (SIZE_T)n * sizeof(STEPNET_NAME), SN_TAG);
    ns->Bucket = (sn_u32 *)ExAllocatePoolZero(NonPagedPoolNx, (SIZE_T)nb * sizeof(sn_u32), SN_TAG);
    ns->Next = (sn_u32 *)ExAllocatePoolZero(NonPagedPoolNx, (SIZE_T)n * sizeof(sn_u32), SN_TAG);
    if (!ns->Entries || !ns->Bucket || !ns->Next) {
        SnFreeNameSet(ns);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(ns->Entries, in, (SIZE_T)n * sizeof(STEPNET_NAME));
    sn_nametab_build(&ns->Tab, (const sn_name_entry *)ns->Entries, n, ns->Bucket, nb, ns->Next);
    *out = ns;
    return STATUS_SUCCESS;
}

/* Rules held now. Writers hold gPolicyWriteMutex, so the set cannot be freed meanwhile. */
static void SnHeldRules(const STEPNET_RULE **r, ULONG *n) {
    *r = gRuleSet ? gRuleSet->Entries : NULL;
    *n = gRuleSet ? gRuleSet->Tab.n : 0;
}

/*
 * IOCTL_STEPNET_APPLY_POLICY: everything is checked and built first, then swapped
 * in under one hold of gPolicyLock. Any error returns before the swap, so the
 * policy in force stays in force (last known good): a policy is never half
 * applied (e.g. new names with old rules).
 */
static NTSTATUS SnApplyPolicy(const UINT8 *buf, ULONG inLen) {
    if (inLen < sizeof(STEPNET_POLICY)) {
        return STATUS_INVALID_PARAMETER;
    }
    STEPNET_POLICY h;
    RtlCopyMemory(&h, buf, sizeof(h));
    if (h.Version != STEPNET_PROTOCOL_VERSION) {
        return STATUS_REVISION_MISMATCH;
    }
    const UINT32 known = STEPNET_APPLY_CONFIG | STEPNET_APPLY_RULES | STEPNET_APPLY_RULES_APPEND |
                         STEPNET_APPLY_NAMES | STEPNET_APPLY_PROXIES;
    BOOLEAN rules = (h.Parts & STEPNET_APPLY_RULES) != 0;
    BOOLEAN append = (h.Parts & STEPNET_APPLY_RULES_APPEND) != 0;
    if ((h.Parts & ~known) != 0 || (rules && append) || h.Reserved != 0 || h.RuleCount > STEPNET_MAX_RULES ||
        h.NameCount > STEPNET_MAX_NAMES || h.ProxyCount > STEPNET_MAX_PROXIES ||
        (!rules && !append && h.RuleCount != 0) || (!(h.Parts & STEPNET_APPLY_NAMES) && h.NameCount != 0) ||
        (!(h.Parts & STEPNET_APPLY_PROXIES) && h.ProxyCount != 0)) {
        return STATUS_INVALID_PARAMETER;
    }
    SIZE_T want = sizeof(STEPNET_POLICY) + (SIZE_T)h.RuleCount * sizeof(STEPNET_RULE) +
                  (SIZE_T)h.NameCount * sizeof(STEPNET_NAME) + (SIZE_T)h.ProxyCount * sizeof(STEPNET_PROXY);
    if (want != inLen) {
        return STATUS_INVALID_PARAMETER;
    }
    const STEPNET_RULE *inRules = (const STEPNET_RULE *)(buf + sizeof(STEPNET_POLICY));
    const STEPNET_NAME *inNames = (const STEPNET_NAME *)(inRules + h.RuleCount);
    const STEPNET_PROXY *inProxies = (const STEPNET_PROXY *)(inNames + h.NameCount);
    if (h.Parts & STEPNET_APPLY_CONFIG) {
        NTSTATUS cs = SnCheckConfig(&h.Config);
        if (!NT_SUCCESS(cs)) {
            return cs;
        }
    }
    if (!SnRulesValid(inRules, h.RuleCount) || !SnNamesValid(inNames, h.NameCount)) {
        return STATUS_INVALID_PARAMETER;
    }
    SN_RULESET *rs = NULL;
    SN_NAMESET *ns = NULL;
    NTSTATUS st = STATUS_SUCCESS;
    if (rules || append) {
        const STEPNET_RULE *held = NULL;
        ULONG nheld = 0;
        if (append) {
            SnHeldRules(&held, &nheld);
        }
        st = SnBuildRuleSet(held, nheld, inRules, h.RuleCount, &rs);
    }
    if (NT_SUCCESS(st) && (h.Parts & STEPNET_APPLY_NAMES)) {
        st = SnBuildNameSet(inNames, h.NameCount, &ns);
    }
    if (!NT_SUCCESS(st)) {
        SnFreeRuleSet(rs);
        SnFreeNameSet(ns);
        return st;
    }
    SN_RULESET *oldRules = NULL;
    SN_NAMESET *oldNames = NULL;
    KIRQL irql = ExAcquireSpinLockExclusive(&gPolicyLock);
    if (h.Parts & STEPNET_APPLY_CONFIG) {
        SnSetConfigLocked(&h.Config);
    }
    if (rules || append) {
        oldRules = gRuleSet;
        gRuleSet = rs;
    }
    if (h.Parts & STEPNET_APPLY_NAMES) {
        oldNames = gNameSet;
        gNameSet = ns;
    }
    if (h.Parts & STEPNET_APPLY_PROXIES) {
        if (h.ProxyCount) {
            RtlCopyMemory(gProxies, inProxies, h.ProxyCount * sizeof(STEPNET_PROXY));
        }
        gProxyCount = h.ProxyCount;
    }
    InterlockedIncrement(&gPolicyGen);
    ExReleaseSpinLockExclusive(&gPolicyLock, irql);
    /* no classify can hold them: they read them under the shared lock */
    SnFreeRuleSet(oldRules);
    SnFreeNameSet(oldNames);
    return STATUS_SUCCESS;
}

static NTSTATUS SnIoctlInner(ULONG code, PVOID buf, ULONG inLen, ULONG outLen, ULONG_PTR *info) {
    *info = 0;
    KIRQL irql;
    switch (code) {
    case IOCTL_STEPNET_GET_VERSION:
        if (outLen < sizeof(UINT32)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        *(UINT32 *)buf = STEPNET_PROTOCOL_VERSION;
        *info = sizeof(UINT32);
        return STATUS_SUCCESS;

    case IOCTL_STEPNET_SET_CONFIG: {
        if (inLen != sizeof(STEPNET_CONFIG)) {
            return STATUS_INVALID_PARAMETER;
        }
        STEPNET_CONFIG c = *(STEPNET_CONFIG *)buf;
        NTSTATUS cs = SnCheckConfig(&c);
        if (!NT_SUCCESS(cs)) {
            return cs;
        }
        irql = ExAcquireSpinLockExclusive(&gPolicyLock);
        SnSetConfigLocked(&c);
        InterlockedIncrement(&gPolicyGen);
        ExReleaseSpinLockExclusive(&gPolicyLock, irql);
        return STATUS_SUCCESS;
    }

    case IOCTL_STEPNET_RESET: {
        irql = ExAcquireSpinLockExclusive(&gPolicyLock);
        gMode = STEPNET_MODE_OBSERVE;
        gFlags = 0;
        SN_RULESET *oldRules = gRuleSet;
        gRuleSet = NULL;
        SN_NAMESET *old = gNameSet;
        gNameSet = NULL;
        gProxyCount = 0;
        InterlockedIncrement(&gPolicyGen);
        ExReleaseSpinLockExclusive(&gPolicyLock, irql);
        SnFreeRuleSet(oldRules); /* no classify can hold them: they read them under the shared lock */
        SnFreeNameSet(old);
        return STATUS_SUCCESS;
    }

    case IOCTL_STEPNET_REAUTHORIZE:
        return SnReauthorize();

    case IOCTL_STEPNET_APPLY_POLICY:
        return SnApplyPolicy((const UINT8 *)buf, inLen);

    case IOCTL_STEPNET_SET_RULES:
    case IOCTL_STEPNET_ADD_RULES: {
        BOOLEAN replace = code == IOCTL_STEPNET_SET_RULES;
        if ((!replace && inLen == 0) || inLen % sizeof(STEPNET_RULE) != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        ULONG n = inLen / sizeof(STEPNET_RULE);
        STEPNET_RULE *in = (STEPNET_RULE *)buf;
        if (!SnRulesValid(in, n)) {
            return STATUS_INVALID_PARAMETER;
        }
        const STEPNET_RULE *held = NULL;
        ULONG nheld = 0;
        if (!replace) {
            SnHeldRules(&held, &nheld);
        }
        SN_RULESET *rs;
        NTSTATUS st = SnBuildRuleSet(held, nheld, in, n, &rs);
        if (!NT_SUCCESS(st)) {
            return st; /* the rules held stay in force */
        }
        irql = ExAcquireSpinLockExclusive(&gPolicyLock);
        SN_RULESET *old = gRuleSet;
        gRuleSet = rs;
        InterlockedIncrement(&gPolicyGen);
        ExReleaseSpinLockExclusive(&gPolicyLock, irql);
        SnFreeRuleSet(old);
        return STATUS_SUCCESS;
    }

    case IOCTL_STEPNET_SET_NAMES: {
        if (inLen % sizeof(STEPNET_NAME) != 0 || inLen / sizeof(STEPNET_NAME) > STEPNET_MAX_NAMES) {
            return STATUS_INVALID_PARAMETER;
        }
        ULONG n = inLen / sizeof(STEPNET_NAME);
        STEPNET_NAME *in = (STEPNET_NAME *)buf;
        if (!SnNamesValid(in, n)) {
            return STATUS_INVALID_PARAMETER;
        }
        /* build the new set outside the lock, swap it in, free the old one */
        SN_NAMESET *ns;
        NTSTATUS st = SnBuildNameSet(in, n, &ns);
        if (!NT_SUCCESS(st)) {
            return st;
        }
        irql = ExAcquireSpinLockExclusive(&gPolicyLock);
        SN_NAMESET *old = gNameSet;
        gNameSet = ns;
        InterlockedIncrement(&gPolicyGen);
        ExReleaseSpinLockExclusive(&gPolicyLock, irql);
        SnFreeNameSet(old);
        return STATUS_SUCCESS;
    }

    case IOCTL_STEPNET_SET_PROXIES: {
        if (inLen % sizeof(STEPNET_PROXY) != 0 || inLen / sizeof(STEPNET_PROXY) > STEPNET_MAX_PROXIES) {
            return STATUS_INVALID_PARAMETER;
        }
        ULONG n = inLen / sizeof(STEPNET_PROXY);
        irql = ExAcquireSpinLockExclusive(&gPolicyLock);
        if (n) {
            RtlCopyMemory(gProxies, buf, n * sizeof(STEPNET_PROXY));
        }
        gProxyCount = n;
        InterlockedIncrement(&gPolicyGen);
        ExReleaseSpinLockExclusive(&gPolicyLock, irql);
        return STATUS_SUCCESS;
    }

    case IOCTL_STEPNET_HEARTBEAT:
        InterlockedExchange64(&gLastHeartbeat, (LONG64)KeQueryInterruptTime());
        return STATUS_SUCCESS;

    case IOCTL_STEPNET_READ_EVENTS: {
        ULONG max = outLen / sizeof(STEPNET_EVENT);
        if (max == 0) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        STEPNET_EVENT *o = (STEPNET_EVENT *)buf;
        ULONG n = 0;
        KLOCK_QUEUE_HANDLE lh;
        KeAcquireInStackQueuedSpinLock(&gEventLock, &lh);
        while (n < max && gEventCount > 0) {
            o[n++] = gEvents[gEventHead];
            gEventHead = (gEventHead + 1) % SN_MAX_EVENTS;
            gEventCount--;
        }
        KeReleaseInStackQueuedSpinLock(&lh);
        *info = n * sizeof(STEPNET_EVENT);
        return STATUS_SUCCESS;
    }

    case IOCTL_STEPNET_GET_STATS: {
        if (outLen < sizeof(STEPNET_STATS)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        STEPNET_STATS s = gStats;
        s.ActiveFlows = (UINT64)(gFlowCount < 0 ? 0 : gFlowCount);
        irql = ExAcquireSpinLockShared(&gPolicyLock);
        s.Mode = gMode;
        ExReleaseSpinLockShared(&gPolicyLock, irql);
        irql = ExAcquireSpinLockShared(&gPolicyLock);
        s.LeaseExpired = SnLeaseOkLocked() ? 0 : 1; /* current deadline, not the last classify */
        ExReleaseSpinLockShared(&gPolicyLock, irql);
        *(STEPNET_STATS *)buf = s;
        *info = sizeof(STEPNET_STATS);
        return STATUS_SUCCESS;
    }
    }
    return STATUS_INVALID_DEVICE_REQUEST;
}

/* Policy writers run one at a time (see gPolicyWriteMutex). */
static NTSTATUS SnIoctl(ULONG code, PVOID buf, ULONG inLen, ULONG outLen, ULONG_PTR *info) {
    BOOLEAN writer = code == IOCTL_STEPNET_SET_CONFIG || code == IOCTL_STEPNET_RESET ||
                     code == IOCTL_STEPNET_ADD_RULES || code == IOCTL_STEPNET_SET_RULES ||
                     code == IOCTL_STEPNET_SET_NAMES || code == IOCTL_STEPNET_SET_PROXIES ||
                     code == IOCTL_STEPNET_APPLY_POLICY;
    if (writer) {
        ExAcquireFastMutex(&gPolicyWriteMutex);
    }
    NTSTATUS st = SnIoctlInner(code, buf, inLen, outLen, info);
    if (writer) {
        ExReleaseFastMutex(&gPolicyWriteMutex);
    }
    return st;
}

_Dispatch_type_(IRP_MJ_DEVICE_CONTROL) static NTSTATUS SnDispatchIoctl(PDEVICE_OBJECT dev, PIRP irp) {
    UNREFERENCED_PARAMETER(dev);
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    ULONG_PTR info = 0;
    NTSTATUS st = SnIoctl(sp->Parameters.DeviceIoControl.IoControlCode, irp->AssociatedIrp.SystemBuffer,
                          sp->Parameters.DeviceIoControl.InputBufferLength,
                          sp->Parameters.DeviceIoControl.OutputBufferLength, &info);
    irp->IoStatus.Status = st;
    irp->IoStatus.Information = NT_SUCCESS(st) ? info : 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return st;
}

_Dispatch_type_(IRP_MJ_CREATE) _Dispatch_type_(IRP_MJ_CLOSE) _Dispatch_type_(IRP_MJ_CLEANUP)
static NTSTATUS SnDispatchSimple(PDEVICE_OBJECT dev, PIRP irp) {
    UNREFERENCED_PARAMETER(dev);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

/* -------------------------------------------------------- load/unload ---- */

static void SnFreeGlobals(void) {
    SnFreeRuleSet(gRuleSet);
    gRuleSet = NULL;
    SnFreeNameSet(gNameSet);
    gNameSet = NULL;
    if (gEvents) {
        ExFreePoolWithTag(gEvents, SN_TAG);
        gEvents = NULL;
    }
}

DRIVER_UNLOAD SnUnload;
void SnUnload(PDRIVER_OBJECT drv) {
    UNREFERENCED_PARAMETER(drv);
    SnSweepFlows();
    if (gEngine) {
        FwpmEngineClose0(gEngine); /* dynamic session: our filters/callouts/sublayer go away */
        gEngine = NULL;
    }
    SnUnregisterCallouts();
    /* injected NXDOMAIN packets still in the stack own NBLs from our pool */
    LARGE_INTEGER wait;
    wait.QuadPart = -10 * 1000 * 10; /* 10 ms */
    while (gPendingInjections > 0) {
        KeDelayExecutionThread(KernelMode, FALSE, &wait);
    }
    if (gInjection) {
        FwpsInjectionHandleDestroy0(gInjection);
        gInjection = NULL;
    }
    if (gNblPool) {
        NdisFreeNetBufferListPool(gNblPool);
        gNblPool = NULL;
    }
    if (gNdisObject) {
        NdisFreeGenericObject((PNDIS_GENERIC_OBJECT)gNdisObject);
        gNdisObject = NULL;
    }
    UNICODE_STRING link = RTL_CONSTANT_STRING(STEPNET_DOS_DEVICE_NAME);
    IoDeleteSymbolicLink(&link);
    if (gDevice) {
        IoDeleteDevice(gDevice);
        gDevice = NULL;
    }
    SnFreeGlobals();
}

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg) {
    UNREFERENCED_PARAMETER(reg);
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);

    KeInitializeSpinLock(&gEventLock);
    KeInitializeSpinLock(&gFlowLock);
    InitializeListHead(&gFlows);
    gPolicyLock = 0;
    ExInitializeFastMutex(&gPolicyWriteMutex);
    ExInitializeFastMutex(&gReauthMutex);

    gEvents = (STEPNET_EVENT *)ExAllocatePoolZero(NonPagedPoolNx, sizeof(STEPNET_EVENT) * SN_MAX_EVENTS, SN_TAG);
    if (!gEvents) {
        SnFreeGlobals();
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    UNICODE_STRING name = RTL_CONSTANT_STRING(STEPNET_NT_DEVICE_NAME);
    NTSTATUS st = IoCreateDeviceSecure(drv, 0, &name, STEPNET_DEVICE_TYPE, FILE_DEVICE_SECURE_OPEN, FALSE,
                                       &SDDL_DEVOBJ_SYS_ALL, &SN_DEVICE_CLASS, &gDevice);
    if (!NT_SUCCESS(st)) {
        SnFreeGlobals();
        return st;
    }
    UNICODE_STRING link = RTL_CONSTANT_STRING(STEPNET_DOS_DEVICE_NAME);
    st = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(st)) {
        IoDeleteDevice(gDevice);
        gDevice = NULL;
        SnFreeGlobals();
        return st;
    }
    drv->MajorFunction[IRP_MJ_CREATE] = SnDispatchSimple;
    drv->MajorFunction[IRP_MJ_CLOSE] = SnDispatchSimple;
    drv->MajorFunction[IRP_MJ_CLEANUP] = SnDispatchSimple;
    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = SnDispatchIoctl;
    drv->DriverUnload = SnUnload;

    InterlockedExchange64(&gLastHeartbeat, (LONG64)KeQueryInterruptTime());

    /* NXDOMAIN answers: an injection handle and a pool for the packets we build */
    gNdisObject = (NDIS_HANDLE)NdisAllocateGenericObject(drv, SN_TAG, 0);
    if (gNdisObject) {
        NET_BUFFER_LIST_POOL_PARAMETERS pp = {0};
        pp.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
        pp.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
        pp.Header.Size = NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
        pp.fAllocateNetBuffer = TRUE;
        pp.PoolTag = SN_TAG;
        gNblPool = NdisAllocateNetBufferListPool(gNdisObject, &pp);
    }
    st = FwpsInjectionHandleCreate0(AF_UNSPEC, FWPS_INJECTION_TYPE_TRANSPORT, &gInjection);
    if (!NT_SUCCESS(st) || gNblPool == NULL) {
        SnUnload(drv);
        return NT_SUCCESS(st) ? STATUS_INSUFFICIENT_RESOURCES : st;
    }
    st = SnRegisterWfp();
    if (!NT_SUCCESS(st)) {
        SnUnload(drv);
        return st;
    }
    return STATUS_SUCCESS;
}
