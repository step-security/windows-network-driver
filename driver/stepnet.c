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
 *                        proxy CONNECT / absolute-form requests; allows the flow
 *                        (then steps aside) or drops it.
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
#define SN_MAX_TRACKED_FLOWS 8192 /* flows with a context at the same time */

#ifndef RPC_C_AUTHN_WINNT
#define RPC_C_AUTHN_WINNT 10
#endif

C_ASSERT(sizeof(STEPNET_CONFIG) == 24);
C_ASSERT(sizeof(STEPNET_RULE) == 24);
C_ASSERT(sizeof(STEPNET_NAME) == 260);
C_ASSERT(sizeof(STEPNET_PROXY) == 20);
C_ASSERT(sizeof(STEPNET_EVENT) == 568);
C_ASSERT(sizeof(STEPNET_STATS) == 56);

/* {6c1b8f62-3d7e-4c3a-9a51-2f0d8b7e5a10} .. {...15} */
DEFINE_GUID(SN_SUBLAYER, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x10);
DEFINE_GUID(SN_CALLOUT_CONNECT_V4, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x11);
DEFINE_GUID(SN_CALLOUT_CONNECT_V6, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x12);
DEFINE_GUID(SN_CALLOUT_FLOW_V4, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x13);
DEFINE_GUID(SN_CALLOUT_FLOW_V6, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x14);
DEFINE_GUID(SN_CALLOUT_STREAM_V4, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x15);
DEFINE_GUID(SN_CALLOUT_STREAM_V6, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x16);
DEFINE_GUID(SN_DEVICE_CLASS, 0x6c1b8f62, 0x3d7e, 0x4c3a, 0x9a, 0x51, 0x2f, 0x0d, 0x8b, 0x7e, 0x5a, 0x17);

/* ------------------------------------------------------------- state ---- */

typedef enum _SN_KIND { SN_KIND_TLS = 1, SN_KIND_HTTP = 2, SN_KIND_PROXY = 3 } SN_KIND;
typedef enum _SN_STATE { SN_ST_REQUEST = 0, SN_ST_WAIT_RESPONSE = 1, SN_ST_DONE = 2 } SN_STATE;

typedef struct _SN_FLOW {
    LIST_ENTRY Link;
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
    UINT64 SkipBytes; /* request body bytes still to pass before the next request */
    WCHAR Path[STEPNET_PATH_CHARS];
    UINT8 *Buf; /* SN_MAX_INSPECT bytes, allocated on first use */
} SN_FLOW;

static PDEVICE_OBJECT gDevice;
static HANDLE gEngine;
static UINT32 gCalloutIds[6]; /* connect v4/v6, flow v4/v6, stream v4/v6 */
static BOOLEAN gCalloutRegistered[6];
static volatile LONG gUnloading;

/* policy (EX_SPIN_LOCK: shared in classify, exclusive in IOCTLs) */
static EX_SPIN_LOCK gPolicyLock;
static UINT32 gMode = STEPNET_MODE_OBSERVE;
static UINT32 gFlags;
static UINT32 gLeaseMs;
static UINT64 gAgentPid;
static STEPNET_RULE *gRules;
static ULONG gRuleCount;
static STEPNET_NAME *gNames;
static ULONG gNameCount;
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

static BOOLEAN SnAddrInPrefix(const UINT8 *addr, const UINT8 *net, UINT32 bits, UINT32 maxBits) {
    if (bits > maxBits) {
        bits = maxBits;
    }
    UINT32 full = bits / 8;
    if (full && RtlCompareMemory(addr, net, full) != full) {
        return FALSE;
    }
    UINT32 rem = bits % 8;
    if (rem) {
        UINT8 mask = (UINT8)(0xFF << (8 - rem));
        if ((addr[full] & mask) != (net[full] & mask)) {
            return FALSE;
        }
    }
    return TRUE;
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

/* Returns the first matching rule action for (addr, port, proto) or 0. Block rules win. */
static UINT8 SnMatchRulesLocked(UINT16 family, const UINT8 *addr, UINT16 port, UINT8 proto) {
    UINT8 result = 0;
    UINT32 maxBits = family == STEPNET_FAMILY_V4 ? 32 : 128;
    for (ULONG i = 0; i < gRuleCount; i++) {
        const STEPNET_RULE *r = &gRules[i];
        if (r->Family != family) {
            continue;
        }
        if (r->Port != 0 && r->Port != port) {
            continue;
        }
        if (r->Protocol != 0 && r->Protocol != proto) {
            continue;
        }
        if (!SnAddrInPrefix(addr, r->Addr, r->PrefixLen, maxBits)) {
            continue;
        }
        if (r->Action == STEPNET_RULE_BLOCK) {
            return STEPNET_RULE_BLOCK;
        }
        result = STEPNET_RULE_ALLOW;
    }
    return result;
}

static BOOLEAN SnNameAllowedLocked(const char *name, UINT16 port) {
    for (ULONG i = 0; i < gNameCount; i++) {
        const STEPNET_NAME *n = &gNames[i];
        if (n->Port != 0 && n->Port != port) {
            continue;
        }
        if (sn_name_matches(n->Name, name)) {
            return TRUE;
        }
    }
    return FALSE;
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

/* Policy for a name read from a stream (proxy target, SNI, Host). */
static BOOLEAN SnTargetAllowed(const char *host, UINT16 port) {
    UINT16 fam;
    UINT8 addr[16];
    BOOLEAN allowed;
    KIRQL irql = ExAcquireSpinLockShared(&gPolicyLock);
    if (SnParseIpLiteral(host, &fam, addr)) {
        allowed = SnMatchRulesLocked(fam, addr, port, 6) == STEPNET_RULE_ALLOW;
    } else {
        allowed = SnNameAllowedLocked(host, port);
    }
    ExReleaseSpinLockShared(&gPolicyLock, irql);
    return allowed;
}

static void SnPushEvent(const STEPNET_EVENT *ev) {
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

static void SnFlowDeref(SN_FLOW *f) {
    if (InterlockedDecrement(&f->Ref) == 0) {
        if (f->Buf) {
            ExFreePoolWithTag(f->Buf, SN_TAG);
        }
        ExFreePoolWithTag(f, SN_TAG);
    }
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
    BOOLEAN v6 = inFixed->layerId == FWPS_LAYER_ALE_AUTH_CONNECT_V6;
    UINT16 family = v6 ? STEPNET_FAMILY_V6 : STEPNET_FAMILY_V4;
    UINT8 addr[16] = {0};
    UINT16 rport, lport;
    UINT8 proto;
    UINT32 condFlags;
    const FWP_BYTE_BLOB *app;
    if (v6) {
        const FWP_BYTE_ARRAY16 *a = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS].value.byteArray16;
        if (a) {
            RtlCopyMemory(addr, a->byteArray16, 16);
        }
        rport = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT].value.uint16;
        lport = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_PORT].value.uint16;
        proto = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_PROTOCOL].value.uint8;
        condFlags = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_FLAGS].value.uint32;
        app = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_ALE_APP_ID].value.byteBlob;
    } else {
        UINT32 a = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;
        addr[0] = (UINT8)(a >> 24);
        addr[1] = (UINT8)(a >> 16);
        addr[2] = (UINT8)(a >> 8);
        addr[3] = (UINT8)a;
        rport = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16;
        lport = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT].value.uint16;
        proto = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL].value.uint8;
        condFlags = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_FLAGS].value.uint32;
        app = inFixed->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_ALE_APP_ID].value.byteBlob;
    }
    UINT64 pid = FWPS_IS_METADATA_FIELD_PRESENT(inMeta, FWPS_METADATA_FIELD_PROCESS_ID) ? inMeta->processId : 0;

    BOOLEAN block = FALSE, leaseExpired = FALSE, isAgent = FALSE;
    UINT32 reason = STEPNET_REASON_NONE;
    KIRQL irql = ExAcquireSpinLockShared(&gPolicyLock);
    UINT32 mode = SnEffectiveModeLocked(&leaseExpired);
    isAgent = gAgentPid != 0 && pid == gAgentPid;
    if (isAgent) {
        reason = STEPNET_REASON_NONE;
    } else if (proto == 6 && SnIsProxyLocked(family, addr, rport)) {
        reason = STEPNET_REASON_PROXY; /* requests are checked in the stream */
    } else if (mode == STEPNET_MODE_ALLOWLIST || mode == STEPNET_MODE_DENYLIST) {
        UINT8 m = SnMatchRulesLocked(family, addr, rport, proto);
        if (m == STEPNET_RULE_BLOCK) {
            block = TRUE;
            reason = STEPNET_REASON_BLOCK_RULE;
        } else if (m == STEPNET_RULE_ALLOW) {
            reason = STEPNET_REASON_ALLOW_RULE;
        } else if (mode == STEPNET_MODE_ALLOWLIST) {
            block = TRUE;
            reason = STEPNET_REASON_NO_RULE;
        }
    } else if (leaseExpired) {
        reason = STEPNET_REASON_LEASE_EXPIRED;
    }
    ExReleaseSpinLockShared(&gPolicyLock, irql);

    if (block) {
        /* also vetoes a hard permit from another provider (rights already cleared) */
        out->actionType = FWP_ACTION_BLOCK;
        out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    } else if (canWrite) {
        out->actionType = FWP_ACTION_PERMIT;
    }

    if (isAgent || (condFlags & FWP_CONDITION_FLAG_IS_REAUTHORIZE)) {
        return; /* no event for the client itself or for re-authorization */
    }
    InterlockedIncrement64((LONG64 *)&gStats.Connects);
    if (block) {
        InterlockedIncrement64((LONG64 *)&gStats.Blocks);
    }
    STEPNET_EVENT *ev = (STEPNET_EVENT *)ExAllocatePoolZero(NonPagedPoolNx, sizeof(STEPNET_EVENT), SN_TAG);
    if (ev == NULL) {
        InterlockedIncrement64((LONG64 *)&gStats.EventsDropped);
        return;
    }
    ev->Type = STEPNET_EVENT_CONNECT;
    ev->Verdict = block ? STEPNET_VERDICT_BLOCKED : STEPNET_VERDICT_ALLOWED;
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

/* --------------------------------------------- ALE_FLOW_ESTABLISHED ---- */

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
    BOOLEAN v6 = inFixed->layerId == FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6;
    UINT16 family = v6 ? STEPNET_FAMILY_V6 : STEPNET_FAMILY_V4;
    UINT8 addr[16] = {0};
    UINT16 rport, lport;
    UINT32 dir;
    const FWP_BYTE_BLOB *app;
    if (v6) {
        const FWP_BYTE_ARRAY16 *a = inFixed->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_ADDRESS].value.byteArray16;
        if (a) {
            RtlCopyMemory(addr, a->byteArray16, 16);
        }
        rport = inFixed->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_PORT].value.uint16;
        lport = inFixed->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_LOCAL_PORT].value.uint16;
        dir = inFixed->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_DIRECTION].value.uint32;
        app = inFixed->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_ALE_APP_ID].value.byteBlob;
    } else {
        UINT32 a = inFixed->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_ADDRESS].value.uint32;
        addr[0] = (UINT8)(a >> 24);
        addr[1] = (UINT8)(a >> 16);
        addr[2] = (UINT8)(a >> 8);
        addr[3] = (UINT8)a;
        rport = inFixed->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_PORT].value.uint16;
        lport = inFixed->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_PORT].value.uint16;
        dir = inFixed->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_DIRECTION].value.uint32;
        app = inFixed->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_ALE_APP_ID].value.byteBlob;
    }
    if (dir != FWP_DIRECTION_OUTBOUND) {
        return;
    }
    UINT64 pid = FWPS_IS_METADATA_FIELD_PRESENT(inMeta, FWPS_METADATA_FIELD_PROCESS_ID) ? inMeta->processId : 0;

    SN_KIND kind = 0;
    KIRQL irql = ExAcquireSpinLockShared(&gPolicyLock);
    BOOLEAN leaseExpired;
    UINT32 mode = SnEffectiveModeLocked(&leaseExpired);
    if (gAgentPid != 0 && pid == gAgentPid) {
        kind = 0;
    } else if (SnIsProxyLocked(family, addr, rport)) {
        kind = SN_KIND_PROXY; /* always read: proxied targets are reported in every mode */
    } else if (mode == STEPNET_MODE_ALLOWLIST && (gFlags & STEPNET_FLAG_CHECK_NAMES)) {
        if (rport == 443) {
            kind = SN_KIND_TLS;
        } else if (rport == 80) {
            kind = SN_KIND_HTTP;
        }
    }
    ExReleaseSpinLockShared(&gPolicyLock, irql);
    if (kind == 0) {
        return;
    }
    if (InterlockedIncrement(&gFlowCount) > SN_MAX_TRACKED_FLOWS) {
        InterlockedDecrement(&gFlowCount);
        return; /* over budget: this flow is decided by its address only */
    }
    SN_FLOW *f = (SN_FLOW *)ExAllocatePoolZero(NonPagedPoolNx, sizeof(SN_FLOW), SN_TAG);
    if (f == NULL) {
        InterlockedDecrement(&gFlowCount);
        return;
    }
    f->Ref = 1; /* owned by the WFP association, released in flowDeleteFn */
    f->FlowId = inMeta->flowHandle;
    f->LayerId = v6 ? FWPS_LAYER_STREAM_V6 : FWPS_LAYER_STREAM_V4;
    f->CalloutId = v6 ? gCalloutIds[5] : gCalloutIds[4];
    f->Kind = kind;
    f->State = SN_ST_REQUEST;
    f->Pid = pid;
    f->Family = family;
    f->RemotePort = rport;
    f->LocalPort = lport;
    RtlCopyMemory(f->RemoteAddr, addr, 16);
    SnCopyPath(f->Path, app);

    /* Association happens under gFlowLock so the unload sweep (which sets
     * gUnloading under the same lock) sees every associated flow. */
    KLOCK_QUEUE_HANDLE lh;
    NTSTATUS st = STATUS_SHUTDOWN_IN_PROGRESS;
    KeAcquireInStackQueuedSpinLock(&gFlowLock, &lh);
    if (!gUnloading) {
        st = FwpsFlowAssociateContext0(f->FlowId, f->LayerId, f->CalloutId, (UINT64)(ULONG_PTR)f);
        if (NT_SUCCESS(st)) {
            InsertTailList(&gFlows, &f->Link);
        }
    }
    KeReleaseInStackQueuedSpinLock(&lh);
    if (!NT_SUCCESS(st)) {
        InterlockedDecrement(&gFlowCount);
        SnFlowDeref(f);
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

/* Returns FALSE if it asked for more data (caller returns). */
static BOOLEAN SnNeedMore(FWPS_STREAM_CALLOUT_IO_PACKET0 *io, FWPS_CLASSIFY_OUT0 *out, SIZE_T have, SIZE_T want) {
    if (want <= have || want > SN_MAX_INSPECT || (out->flags & FWPS_CLASSIFY_OUT_FLAG_NO_MORE_DATA) ||
        (out->flags & FWPS_CLASSIFY_OUT_FLAG_BUFFER_LIMIT_REACHED)) {
        return TRUE; /* cannot wait: caller treats it as unreadable */
    }
    io->streamAction = FWPS_STREAM_ACTION_NEED_MORE_DATA;
    io->countBytesRequired = (UINT32)(want - have);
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

/* An outbound HTTP request on a proxy or port-80 flow. */
static void SnHandleRequest(SN_FLOW *f, const UINT8 *buf, SIZE_T have, FWPS_STREAM_CALLOUT_IO_PACKET0 *io,
                            FWPS_CLASSIFY_OUT0 *out) {
    BOOLEAN enforce = SnModeNow() == STEPNET_MODE_ALLOWLIST;
    sn_http_request req;
    sn_result r = sn_parse_http_request(buf, have, SN_MAX_INSPECT, &req);

    if (r == SN_NEED_MORE) {
        if (!SnNeedMore(io, out, have, have + 1)) {
            return;
        }
        r = SN_MALFORMED; /* too big or the flow is ending */
    }
    if (r == SN_NOT_MATCH) {
        if (f->Kind == SN_KIND_PROXY && f->State == SN_ST_WAIT_RESPONSE) {
            /* tunnel bytes sent before the proxy answered (e.g. an early ClientHello) */
            SnPermitBytes(io, out, io->streamData->dataLength);
            return;
        }
        if (f->Kind == SN_KIND_HTTP) {
            SnAllowConnection(io, out, f); /* not HTTP on port 80: address rule already applied */
            return;
        }
        /* proxy flow that is not plain HTTP/1.x: TLS to the proxy, SOCKS, ... */
        SnNameEvent(f, STEPNET_NAME_PROXY_OPAQUE, NULL, 0, enforce ? STEPNET_VERDICT_BLOCKED : STEPNET_VERDICT_ALLOWED,
                    STEPNET_REASON_UNSUPPORTED);
        if (enforce) {
            SnDropConnection(io, out, f);
        } else {
            SnAllowConnection(io, out, f);
        }
        return;
    }
    if (r == SN_MALFORMED || (r == SN_OK && req.http2_preface)) {
        if (f->Kind == SN_KIND_PROXY) {
            SnNameEvent(f, STEPNET_NAME_PROXY_OPAQUE, NULL, 0,
                        enforce ? STEPNET_VERDICT_BLOCKED : STEPNET_VERDICT_ALLOWED, STEPNET_REASON_UNSUPPORTED);
        } else if (enforce) {
            SnNameEvent(f, STEPNET_NAME_HTTP_HOST, NULL, f->RemotePort, STEPNET_VERDICT_BLOCKED,
                        STEPNET_REASON_UNSUPPORTED);
        }
        if (enforce) {
            SnDropConnection(io, out, f);
        } else {
            SnAllowConnection(io, out, f);
        }
        return;
    }

    /* SN_OK: one request head */
    UINT16 kind = STEPNET_NAME_HTTP_HOST;
    UINT16 tport = req.port;
    if (f->Kind == SN_KIND_PROXY) {
        if (req.kind == SN_HTTP_CONNECT) {
            kind = STEPNET_NAME_PROXY_CONNECT;
        } else if (req.kind == SN_HTTP_ABSOLUTE) {
            kind = STEPNET_NAME_PROXY_ABSOLUTE;
            if (tport == 0) {
                tport = 80;
            }
        } else {
            /* origin-form to a proxy is a request for the proxy itself */
            SnNameEvent(f, STEPNET_NAME_PROXY_OPAQUE, req.has_host ? req.host : NULL, 0,
                        enforce ? STEPNET_VERDICT_BLOCKED : STEPNET_VERDICT_ALLOWED, STEPNET_REASON_UNSUPPORTED);
            if (enforce) {
                SnDropConnection(io, out, f);
            } else {
                SnAllowConnection(io, out, f);
            }
            return;
        }
    } else {
        tport = f->RemotePort;
    }

    BOOLEAN allowed = TRUE;
    if (req.has_host) {
        allowed = !enforce || SnTargetAllowed(req.host, tport);
    } else if (enforce && f->Kind == SN_KIND_PROXY) {
        allowed = FALSE;
    }
    /* direct HTTP: report only refusals; proxy: report every request (the real target) */
    if (f->Kind == SN_KIND_PROXY || !allowed) {
        SnNameEvent(f, kind, req.has_host ? req.host : NULL, tport,
                    allowed ? STEPNET_VERDICT_ALLOWED : STEPNET_VERDICT_BLOCKED,
                    allowed ? STEPNET_REASON_NAME_ALLOWED : STEPNET_REASON_NAME_DENIED);
    }
    if (!allowed) {
        SnDropConnection(io, out, f);
        return;
    }
    if (req.kind == SN_HTTP_CONNECT) {
        /* keep reading until the proxy answers 2xx (a 407 may be followed by another CONNECT) */
        f->State = SN_ST_WAIT_RESPONSE;
        SnPermitBytes(io, out, req.header_len);
        return;
    }
    if (req.chunked) {
        /* body length unknown: the next request cannot be found reliably */
        if (enforce && f->Kind == SN_KIND_PROXY) {
            SnNameEvent(f, kind, req.host, tport, STEPNET_VERDICT_BLOCKED, STEPNET_REASON_UNSUPPORTED);
            SnDropConnection(io, out, f);
        } else {
            SnAllowConnection(io, out, f);
        }
        return;
    }
    f->SkipBytes = req.content_length;
    SnPermitBytes(io, out, req.header_len);
}

static void SnHandleTls(SN_FLOW *f, const UINT8 *buf, SIZE_T have, FWPS_STREAM_CALLOUT_IO_PACKET0 *io,
                        FWPS_CLASSIFY_OUT0 *out) {
    char name[SN_MAX_NAME + 1];
    sn_size need = 0;
    sn_result r = sn_parse_tls_sni(buf, have, name, &need);
    if (r == SN_NEED_MORE) {
        if (!SnNeedMore(io, out, have, need)) {
            return;
        }
        r = SN_OK; /* cannot wait: no visible name */
        name[0] = 0;
    }
    if (r == SN_NOT_MATCH || (r == SN_OK && name[0] == 0)) {
        SnAllowConnection(io, out, f); /* no name to check: the address rule decided */
        return;
    }
    BOOLEAN enforce = SnModeNow() == STEPNET_MODE_ALLOWLIST;
    if (r == SN_MALFORMED) {
        if (enforce) {
            SnNameEvent(f, STEPNET_NAME_TLS_SNI, NULL, f->RemotePort, STEPNET_VERDICT_BLOCKED,
                        STEPNET_REASON_UNSUPPORTED);
            SnDropConnection(io, out, f);
        } else {
            SnAllowConnection(io, out, f);
        }
        return;
    }
    if (enforce && !SnTargetAllowed(name, f->RemotePort)) {
        /* the address was allowed (e.g. a shared CDN address) but the name asked for is not */
        SnNameEvent(f, STEPNET_NAME_TLS_SNI, name, f->RemotePort, STEPNET_VERDICT_BLOCKED, STEPNET_REASON_NAME_DENIED);
        SnDropConnection(io, out, f);
        return;
    }
    SnAllowConnection(io, out, f);
}

static void NTAPI SnClassifyStream(const FWPS_INCOMING_VALUES0 *inFixed, const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
                                   void *layerData, const void *classifyContext, const FWPS_FILTER3 *filter,
                                   UINT64 flowContext, FWPS_CLASSIFY_OUT0 *out) {
    UNREFERENCED_PARAMETER(inFixed);
    UNREFERENCED_PARAMETER(inMeta);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);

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
        /* a higher filter removed bytes: our view of the request is incomplete */
        if (SnModeNow() == STEPNET_MODE_ALLOWLIST) {
            SnNameEvent(f, f->Kind == SN_KIND_TLS ? STEPNET_NAME_TLS_SNI : STEPNET_NAME_PROXY_OPAQUE, NULL, 0,
                        STEPNET_VERDICT_BLOCKED, STEPNET_REASON_UNSUPPORTED);
            SnDropConnection(io, out, f);
        } else {
            SnAllowConnection(io, out, f);
        }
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
                SnAllowConnection(io, out, f); /* tunnel is open: the rest is end-to-end */
                goto done;
            }
            if (r == SN_OK) {
                f->State = SN_ST_REQUEST; /* 407 / 403 / ...: the next request is checked again */
                SnPermitBytes(io, out, len);
                goto done;
            }
            /* not an HTTP answer */
            if (SnModeNow() == STEPNET_MODE_ALLOWLIST) {
                SnDropConnection(io, out, f);
            } else {
                SnAllowConnection(io, out, f);
            }
            goto done;
        }
        SnPermitBytes(io, out, len);
        goto done;
    }

    /* outbound */
    if (f->SkipBytes > 0) {
        SIZE_T n = (UINT64)len < f->SkipBytes ? len : (SIZE_T)f->SkipBytes;
        f->SkipBytes -= n;
        SnPermitBytes(io, out, n);
        goto done;
    }
    if (f->Buf == NULL) {
        f->Buf = (UINT8 *)ExAllocatePoolZero(NonPagedPoolNx, SN_MAX_INSPECT, SN_TAG);
        if (f->Buf == NULL) {
            if (SnModeNow() == STEPNET_MODE_ALLOWLIST) {
                SnDropConnection(io, out, f);
            } else {
                SnAllowConnection(io, out, f);
            }
            goto done;
        }
    }
    SIZE_T copied = 0;
    FwpsCopyStreamDataToBuffer0(sd, f->Buf, len < SN_MAX_INSPECT ? len : SN_MAX_INSPECT, &copied);
    if (f->Kind == SN_KIND_TLS) {
        SnHandleTls(f, f->Buf, copied, io, out);
    } else {
        SnHandleRequest(f, f->Buf, copied, io, out);
    }

done:
    SnFlowDeref(f);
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
    for (int i = 5; i >= 0; i--) {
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

/* ------------------------------------------------------------ IOCTLs ---- */

static NTSTATUS SnIoctl(ULONG code, PVOID buf, ULONG inLen, ULONG outLen, ULONG_PTR *info) {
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
        if (c.Version != STEPNET_PROTOCOL_VERSION || c.Mode > STEPNET_MODE_DENYLIST) {
            return STATUS_REVISION_MISMATCH;
        }
        irql = ExAcquireSpinLockExclusive(&gPolicyLock);
        gMode = c.Mode;
        gFlags = c.Flags;
        gLeaseMs = c.LeaseMs;
        gAgentPid = c.AgentPid;
        InterlockedExchange64(&gLastHeartbeat, (LONG64)KeQueryInterruptTime());
        ExReleaseSpinLockExclusive(&gPolicyLock, irql);
        return STATUS_SUCCESS;
    }

    case IOCTL_STEPNET_RESET:
        irql = ExAcquireSpinLockExclusive(&gPolicyLock);
        gMode = STEPNET_MODE_OBSERVE;
        gFlags = 0;
        gRuleCount = 0;
        gNameCount = 0;
        gProxyCount = 0;
        ExReleaseSpinLockExclusive(&gPolicyLock, irql);
        return STATUS_SUCCESS;

    case IOCTL_STEPNET_ADD_RULES: {
        if (inLen == 0 || inLen % sizeof(STEPNET_RULE) != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        ULONG n = inLen / sizeof(STEPNET_RULE);
        STEPNET_RULE *in = (STEPNET_RULE *)buf;
        for (ULONG i = 0; i < n; i++) {
            if ((in[i].Family != STEPNET_FAMILY_V4 && in[i].Family != STEPNET_FAMILY_V6) ||
                (in[i].Action != STEPNET_RULE_ALLOW && in[i].Action != STEPNET_RULE_BLOCK) ||
                in[i].PrefixLen > (in[i].Family == STEPNET_FAMILY_V4 ? 32 : 128)) {
                return STATUS_INVALID_PARAMETER;
            }
        }
        NTSTATUS st = STATUS_SUCCESS;
        irql = ExAcquireSpinLockExclusive(&gPolicyLock);
        if (gRuleCount + n > STEPNET_MAX_RULES) {
            st = STATUS_INSUFFICIENT_RESOURCES;
        } else {
            RtlCopyMemory(&gRules[gRuleCount], in, n * sizeof(STEPNET_RULE));
            gRuleCount += n;
        }
        ExReleaseSpinLockExclusive(&gPolicyLock, irql);
        return st;
    }

    case IOCTL_STEPNET_SET_NAMES: {
        if (inLen % sizeof(STEPNET_NAME) != 0 || inLen / sizeof(STEPNET_NAME) > STEPNET_MAX_NAMES) {
            return STATUS_INVALID_PARAMETER;
        }
        ULONG n = inLen / sizeof(STEPNET_NAME);
        STEPNET_NAME *in = (STEPNET_NAME *)buf;
        for (ULONG i = 0; i < n; i++) {
            if (in[i].Len == 0 || in[i].Len >= STEPNET_NAME_LEN || in[i].Name[in[i].Len] != 0) {
                return STATUS_INVALID_PARAMETER;
            }
        }
        irql = ExAcquireSpinLockExclusive(&gPolicyLock);
        if (n) {
            RtlCopyMemory(gNames, in, n * sizeof(STEPNET_NAME));
        }
        gNameCount = n;
        ExReleaseSpinLockExclusive(&gPolicyLock, irql);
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
        irql = ExAcquireSpinLockShared(&gPolicyLock);
        s.Mode = gMode;
        ExReleaseSpinLockShared(&gPolicyLock, irql);
        s.LeaseExpired = (UINT32)gLeaseExpired;
        *(STEPNET_STATS *)buf = s;
        *info = sizeof(STEPNET_STATS);
        return STATUS_SUCCESS;
    }
    }
    return STATUS_INVALID_DEVICE_REQUEST;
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
    if (gRules) {
        ExFreePoolWithTag(gRules, SN_TAG);
        gRules = NULL;
    }
    if (gNames) {
        ExFreePoolWithTag(gNames, SN_TAG);
        gNames = NULL;
    }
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

    gRules = (STEPNET_RULE *)ExAllocatePoolZero(NonPagedPoolNx, sizeof(STEPNET_RULE) * STEPNET_MAX_RULES, SN_TAG);
    gNames = (STEPNET_NAME *)ExAllocatePoolZero(NonPagedPoolNx, sizeof(STEPNET_NAME) * STEPNET_MAX_NAMES, SN_TAG);
    gEvents = (STEPNET_EVENT *)ExAllocatePoolZero(NonPagedPoolNx, sizeof(STEPNET_EVENT) * SN_MAX_EVENTS, SN_TAG);
    if (!gRules || !gNames || !gEvents) {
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
    st = SnRegisterWfp();
    if (!NT_SUCCESS(st)) {
        SnUnload(drv);
        return st;
    }
    return STATUS_SUCCESS;
}
