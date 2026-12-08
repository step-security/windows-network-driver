# windows-network-driver

`stepnet.sys`: StepSecurity's Windows Filtering Platform (WFP) callout driver, plus its Go client.
It is shared by **agent-windows** (Harden-Runner for Windows runners) and the **on-device firewall**.

## What it does (outbound only)

| WFP layer (IPv4 + IPv6) | What we get | What we do |
|---|---|---|
| `ALE_AUTH_CONNECT` | every new outbound TCP connection / first UDP datagram: PID, exe path, remote IP:port | allow / block in the kernel; report a `connect` event |
| `ALE_FLOW_ESTABLISHED` | the TCP flow handle | attach a small context to flows we must read (explicit proxy; 443/80 when name checks are on) |
| `STREAM` | the first bytes of those flows | read TLS SNI, HTTP `Host`, proxy `CONNECT host:port` / `GET http://host/`; allow the flow or drop it; report a `name` event |

Policy (mode, address rules, allowed names, proxy endpoints) is pushed by the client over `\\.\StepNet`
(SYSTEM only). Verdicts never wait for user mode. If the client stops sending heartbeats for the lease
period, the driver stops enforcing (fails open) and reports it. WFP objects live in a dynamic session owned
by the driver, so they disappear when the driver unloads.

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
driver/snparse.c/.h       bounded TLS/HTTP parsers (also compiled in user mode for tests/fuzzing)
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

## Lab use (test-signed build)

Test-signed drivers load only with test signing on (needs Secure Boot off and a reboot):

```
bcdedit /set testsigning on          & shutdown /r /t 0
certutil -addstore Root stepnet-test.cer
certutil -addstore TrustedPublisher stepnet-test.cer
stepnetctl load C:\stepnet\stepnet.sys
stepnetctl watch -mode allowlist -check-names -allow 10.0.0.0/8 -allow 127.0.0.0/8 -name github.com -name *.github.com
```

## Production signing

Release builds must be Microsoft-signed: attestation signing through Partner Center (EV certificate on the
account) for beta, WHQL/HLK for GA (needed for Windows Server). Signing will run from this repository.
