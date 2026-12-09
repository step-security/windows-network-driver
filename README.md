# windows-network-driver

`stepnet.sys`: StepSecurity's Windows Filtering Platform (WFP) callout driver, plus its Go client.
It is shared by **agent-windows** (Harden-Runner for Windows runners) and the **on-device firewall**.

## What it does (outbound only)

| WFP layer (IPv4 + IPv6) | What we get | What we do |
|---|---|---|
| `ALE_AUTH_CONNECT` | every new outbound TCP connection / first UDP datagram: PID, exe path, remote IP:port | allow / block in the kernel; report a `connect` event |
| `ALE_FLOW_ESTABLISHED` | the TCP flow handle | attach a small context to flows we must read (explicit proxy; 443/80 when name checks are on) |
| `STREAM` | the first bytes of those flows | read TLS SNI, HTTP `Host`, proxy `CONNECT host:port` / `GET http://host/`, DNS over TCP; allow the flow or drop it; report a `name` event |
| `DATAGRAM_DATA` | outbound UDP to port 53 (denylist + `FLAG_INSPECT_DNS`) | read the query name; a blocked name is absorbed and answered with an NXDOMAIN injected on the receive path; other queries pass untouched to the server Windows chose |

Policy (mode, address rules, allowed names, proxy endpoints) is pushed by the client over `\\.\StepNet`
(SYSTEM only). Verdicts never wait for user mode. If the client stops sending heartbeats for the lease
period, the driver stops enforcing (fails open) and reports it. WFP objects live in a dynamic session owned
by the driver, so they disappear when the driver unloads.

### Modes

| Mode | Used by | Connections | Names (SNI / Host / proxy target / DNS) |
|---|---|---|---|
| observe | agent (audit, idle) | allowed, reported | read and reported |
| allowlist | agent (block) | blocked unless an allow rule matches | must match an `allow` name; unreadable = blocked |
| denylist | agent (deny list), on-device firewall | allowed unless a block rule matches | blocked if a `block` name matches (`exempt` wins, then global `block`, then `block`, then `audit`); unreadable = allowed |

Name entries are `example.com` (exact) or `*.example.com` (subdomains only, never `example.com` itself),
kept in a hash table (up to 65,536 entries; replaced atomically). DNS queries match only port-0 entries.
`IOCTL_STEPNET_REAUTHORIZE` applies a new policy to open connections: flows whose name is now denied are
aborted, and a filter change makes Windows re-authorize every open connection's address.

The NXDOMAIN answer has no SOA record, so nothing is negative-cached from it (same as the firewall's old
proxy); clients still flush the Windows DNS cache after a policy change.

### Block-mode rules (decided 2026-12-08 after industry research + Astra review)

| Case | Block mode | Audit / observe |
|---|---|---|
| Inspection table full / no kernel memory | refuse the new connection (at ALE connect; `FwpsFlowAbort0` if it fails later) | allow, report `capacity` |
| ClientHello split across TLS records | records joined (up to 16 KB) and the SNI checked; unreadable = blocked | same parsing, allow, report |
| Chunked request bodies | chunk framing followed, every next request on the connection is checked | same |
| Request pipelined behind a pending CONNECT, CONNECT after a plain request, tunnel bytes before the proxy answers | dropped | allow, report `unsupported` |
| Allowed address but no readable name (TLS without SNI, non-HTTP on 80, no Host) | dropped, unless the address is an explicit **IP-only** rule | allow, report `no_name` |
| HTTP/2 or TLS to the proxy, non-HTTP proxy protocols | dropped | allow, report `unsupported` |

Addresses learned by resolving an allowed name are sent without `IPOnly`, so 443/80 flows to them must carry
an allowed name (a shared CDN address does not allow every site on it). Explicit IP/CIDR policy entries are
sent with `IPOnly`.

## Layout

```
driver/stepnet.c          the driver (WDM, WFP callouts, IOCTLs, event ring, lease)
driver/snparse.c/.h       bounded TLS/HTTP/DNS parsers, NXDOMAIN builder, name hash table (also compiled in user mode for tests/fuzzing)
driver/stepnet_shared.h   IOCTL + struct contract with user mode
driver/stepnet.inf        INF for signing submission / manual install
driver/tests/             parser unit tests and fuzz harness (make test / make fuzz)
stepnet/                  Go client: protocol encoding, Open/SetConfig/AddRules/..., Load/Unload
cmd/stepnetctl/           lab tool: load the driver, push a policy, print events
```

## Build and test

* Parser: `make -C driver/tests test fuzz` (any OS with clang).
* Go: `go test ./...`, `GOOS=windows go build ./cmd/stepnetctl`.
* Driver: CI (`windows-2022`, WDK 10.0.26100) runs
  `msbuild driver\stepnet.vcxproj /p:Configuration=Release /p:Platform=x64` and test-signs the result.

## Known limits

* **Connections opened before the driver loaded are not name-checked.** The TLS name / HTTP Host
  is read from a connection's first bytes, so only connections that start while the driver is
  loaded are tracked, and `IOCTL_STEPNET_REAUTHORIZE` closes only those (plus whatever the
  address rules block: Windows re-checks every open connection's address). An already open
  connection to a name blocked later keeps working until it ends. Accepted for the firewall
  (see its ADR 0010); the agent loads the driver at service start, before any job runs.

## Branches

Same flow as agent-windows and ondevice-firewall-windows: feature branch -> PR to `int` -> PR from
`int` to `main` (the `Branch flow` check fails any other PR to `main`).

* `int`: what the agent's and the firewall's int builds use. They pin the Go module to an `int`
  commit (`go get github.com/step-security/windows-network-driver@<int commit>`) and take
  `stepnet.sys` from the CI run of that commit.
* `main`: what their production releases use, the same way, from a `main` commit.

Change the protocol (`stepnet_shared.h`) only together with its Go mirror, and bump
`STEPNET_PROTOCOL_VERSION`: a client refuses a driver with another version.

## Lab use (test-signed build)

Test-signed drivers load only with test signing on (needs Secure Boot off and a reboot):

```
bcdedit /set testsigning on          & shutdown /r /t 0
certutil -addstore Root stepnet-test.cer
certutil -addstore TrustedPublisher stepnet-test.cer
stepnetctl load C:\stepnet\stepnet.sys
stepnetctl watch -mode allowlist -check-names -allow 10.0.0.0/8 -allow 127.0.0.0/8 -name github.com -name *.github.com
stepnetctl watch -mode denylist -inspect-dns -check-names -block-name *.example.org -exempt-name ok.example.org
stepnetctl policy -block-name *.example.org -block-name example.net    # from another shell: replace + re-check
```

## Production signing

Release builds must be Microsoft-signed: attestation signing through Partner Center (EV certificate on the
account) for beta, WHQL/HLK for GA (needed for Windows Server). Signing will run from this repository.
