---
name: tcp-dns-quic-optimizer
description: >-
  Use this skill to generate, apply, verify, or roll back OS-level TCP stack
  optimizations (Autotuning, RSS, RSC, BBR, FQ), L4S/AccECN congestion tuning,
  Windows QoS bandwidth release (NonBestEffortLimit=0), Hardware Task Offload (DisableTaskOffload=0),
  MTU Black Hole mitigation (RFC 4821 PLPMTUD), Anycast DoH encryption (Cloudflare/Google/Quad9 ECH),
  and hierarchical L1-L7 triage repairs under strict Zero NetLoss safety invariants.
---

# TCP, DNS & Triage Optimizer (Zero NetLoss, NetPulse Go)

Applies cross-platform network stack tuning, ECN/AutoDoH configuration, PAC/DNS switching, and automatic rollback under **Zero NetLoss** via [`dist/NetPulse.exe`](../../../dist/NetPulse.exe).

## Optimization Workflows

### 1. Preview Safe TCP / ECN-L4S / QoS / AutoDoH Plan (Dry-Run)
```powershell
.\dist\NetPulse.exe optimize
```
*Preserves fast `InitialRTO <= 2000ms`, configures Autotuning Normal, RSS, RSC, ECN capability, TCP timestamps, Windows `NonBestEffortLimit=0`, and AutoDoH/DNR (or Linux FQ + BBR).*

### 2. Apply & Auto-Verify Connectivity (Zero NetLoss Rollback)
```powershell
.\dist\NetPulse.exe optimize --execute
```

### 3. Instant Safe Rollback (TCP/QoS or Full System Restore)
```powershell
.\dist\NetPulse.exe rollback --execute
.\dist\NetPulse.exe rollback --all --execute
```

### 4. Reversible System DNS & PAC Proxy Guard
```powershell
.\dist\NetPulse.exe system-dns --enable --execute
.\dist\NetPulse.exe pac --enable --execute
```
