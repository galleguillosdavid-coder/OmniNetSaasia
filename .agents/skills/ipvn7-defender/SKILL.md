---
name: ipvn7-defender
description: Use this skill when maintaining, auditing, testing, or releasing NetPulse (IPvN7 v2, Go 1.26.4 Pure Stdlib): causal diagnostics, EndpointShield Zero NetLoss, DoH/Strict-DoT X25519MLKEM768 DNS Guard, RFC 1928 Anti-SSRF SOCKS5 Gateway, optional PQC Mesh/Wintun, and Matrix UI.
---

# NetPulse (IPvN7 v2) Autonomous Operations & Antigravity Skill

## 1. Architecture & Active Package Layout (`Go 1.26.4` Pure Stdlib + `kreiger2`)
- Zero external dependencies in [`go.mod`](../../go.mod); all functions in `cmd/` + `internal/` must remain `<= 120` lines (`Fitness Score = 100/100`).
- Core packages:
  - [`internal/core/`](../../internal/core): Canonical IP/SSRF/NAT64/ISATAP classification, DNS wire/SVCB/Bailiwick parsing, phishing/DGA heuristics, causal bottleneck classifier (`DiagnoseCausalBottleneck`), and bounded `IPRateLimiter`.
  - [`internal/probe/`](../../internal/probe): Decoupled idle probes (`Gateway`, `BenchmarkDNS` HTTP/2 PQC `X25519MLKEM768`, `HTTP/3 QUIC`, `DoQ` `RFC 9250`, DF-bit `DiscoverPathMTU`) + `MeasureBufferbloat`.
  - [`internal/shield/`](../../internal/shield): Win32 `iphlpapi.dll` + `CreateToolhelp32Snapshot` socket→PID→EXE audit, ARP radar, EN/ES Firewall/Wi-Fi/TCP stack inspection (`ECN`, `RACK`, `InitialRTO`), reversible TCP/QoS/AutoDoH tuning, System DNS, PAC WinINET, Autostart, and UAC under **Zero NetLoss**.
  - [`internal/dns/`](../../internal/dns): UDP+TCP (`RFC 7766`) DNS Guard (`:53553` default), SSRF-safe feeds (`phishing_army`, `stevenblack`, `urlhaus` + `feed_meta.json`), DoH/Strict-DoT TLS 1.3 `X25519MLKEM768` with `Content-Type` validation, Rebinding/DDR/DNSSEC/Heuristics, and `.ipv7`.
  - [`internal/proxy/`](../../internal/proxy): RFC 1928 `SOCKS5` (`:1080`) Anti-SSRF gateway with shared-activity duplex relay timeout and `/proxy.pac`.
  - [`internal/mesh/`](../../internal/mesh): Optional DPAPI/AES-256-GCM keystore, Ed25519 + X25519 + ML-KEM-768 (`crypto/mlkem`), STUN RFC 5389, Collective Immunity, UDP Mesh, and `dist/wintun.dll` (`LazyDLL`).
  - [`internal/app/`](../../internal/app) & [`cmd/netpulse/main.go`](../../cmd/netpulse/main.go): Embedded Matrix Dashboard (`//go:embed web/`) with anti-rebinding/CSRF guards, SSE `/api/events`, native Win32 Tray (`Shell_NotifyIconW`), and 21-subcommand CLI compiled to [`dist/NetPulse.exe`](../../dist/NetPulse.exe).

## 2. Inviolable Guardrails
1. **Zero NetLoss:** Never mutate firewall rules, Wintun interfaces, TCP/QoS tuning, PAC, or OS DNS without explicit `--execute` / `execute: true`, prior snapshot, connectivity verification, and automatic rollback.
2. **Verification & Fitness Gate:** Run `python scripts/verify_netpulse.py`, `python scripts/fitness_audit.py --target go` (`100/100`), `go test -v -count=1 ./...`, `GOOS=linux go build ./...`, and `git diff --check`.
3. **Live In-Situ Verification:** Rebuild [`dist/NetPulse.exe`](../../dist/NetPulse.exe) (`go build -ldflags "-s -w" -o dist/NetPulse.exe ./cmd/netpulse`), validate `.\dist\NetPulse.exe diagnose`, `.\dist\NetPulse.exe audit`, `.\dist\NetPulse.exe dns-health`, and probe live daemon `:8770` + UI.
4. **Context Hygiene (`DEC-017`) & Macro Cycle Pacing:** Keep `.continuity/{STATE,DECISIONS,TASK}.md` compact and self-contained; recommend `/compact` on long sessions; wait **40 minutes** (`schedule(DurationSeconds=2400)`) between autonomous macro cycles / multi-item queue steps.
