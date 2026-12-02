---
name: deep-network-diagnostics
description: >-
  Use this skill when performing deep network telemetry across OSI layers L1-L7:
  gateway/internet reachability, RFC 3550 jitter, bufferbloat grading, DF-bit
  binary-search Path MTU discovery, active TCP/UDP socket state inspection,
  Zero-Trust Gateway MAC locking (ARP spoofing detection), Wi-Fi 7 MLO radio quality,
  and DNS-over-QUIC (DoQ RFC 9250) telemetry.
---

# Deep Network Diagnostics (L1–L7, NetPulse Go)

Provides non-destructive deep telemetry across physical/link, IP/MTU, transport sockets, and encrypted DNS resolution via [`dist/NetPulse.exe`](../../../dist/NetPulse.exe).

## Available Diagnostic Routines

### 1. Full L1–L7 Causal Sweep + Bufferbloat + Path MTU + DoQ/HTTP3
```powershell
.\dist\NetPulse.exe diagnose
```

### 2. Win32 Socket→PID→EXE, Zero-Trust Gateway ARP Pin, Wi-Fi & TCP Stack Audit
```powershell
.\dist\NetPulse.exe audit
# Re-pin router MAC after legitimate gateway replacement:
.\dist\NetPulse.exe audit --reset-gateway-pin --execute
```

### 3. Encrypted DNS (DoH / Strict-DoT `X25519MLKEM768` + ECH RFC 9849) & OS AutoDoH Health
```powershell
.\dist\NetPulse.exe dns-health
```

### 4. SOCKS5 Anti-SSRF & Dual-Stack Happy Eyeballs Evaluation
```powershell
.\dist\NetPulse.exe socks5-test cloudflare.com 443
```
