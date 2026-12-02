# MANIFIESTO OPERACIONAL AUTÓNOMO — NETPULSE (`Go 1.26.4` Pure Stdlib)
## Protocolo de Diagnóstico Causal, Defensa Zero NetLoss y Evolución Continua

> [!IMPORTANT]
> ### Directiva Suprema de Prioridad 0 (`DEC-021`)
> **1. Independencia Total del Proyecto:** Este manifiesto rige exclusivamente este workspace (**NetPulse / IPvN7 v2** en Go 1.26.4 Pure Stdlib, `0` dependencias externas en `go.mod`).
> **2. Principios Rectores Inviolables:** *Autonomía Operativa, Comunicación Breve (3–5 viñetas), Cero Bloqueos, Invariante Zero NetLoss (Snapshot Previo + Sonda de Conectividad + Auto-Rollback), `0` funciones `>120` líneas (`kreiger2`), **Fitness Score `100/100`** y 100% Tests Aprobados (`go test -count=1 ./...`)*.
> **3. Verificación Empírica Real In Situ:** Ninguna afirmación sin prueba real sobre el host (`dist/NetPulse.exe diagnose`, `dist/NetPulse.exe audit`, `dist/NetPulse.exe dns-health` y demonio vivo `:8770`).

---

## 1. Arquitectura Funcional Activa (`cmd/` + `internal/`)

1. **[`internal/core/`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/core):** Núcleo puro: IPs canónicas/Anti-SSRF/NAT64, wire DNS (`RFC 1035/6891/9460/9848`), TTL real (`ComputePositiveTTL`/`UpdateCachedDNSWire`), heurísticas phishing/DGA, diagnóstico causal `DiagnoseCausalBottleneck` y `IPRateLimiter` acotado.
2. **[`internal/probe/`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/probe):** Telemetría L1–L7: Gateway vs Internet RTT, Jitter RFC 3550, Bufferbloat bajo carga (`A+..F`), benchmark DoH PQC/UDP, QUIC/HTTP3/DoQ (`RFC 9250`) y Path MTU DF-bit.
3. **[`internal/shield/`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/shield):** Escudo Endpoint Win32/Multi-OS (`iphlpapi.dll` + `CreateToolhelp32Snapshot`, clasificación wildcard `0.0.0.0/::`), LAN ARP Radar + **Zero-Trust Gateway MAC Pinning por SSID**, Wi-Fi/Firewall/TCP stack tuning, System DNS, PAC WinINET, Autostart y UAC bajo **Zero NetLoss** (base para Cibersegurito `DEC-022`: persistencia/LOLBins, `WinVerifyTrust`, gestión/optimización de Antivirus, integridad `hosts`/Root CAs, paridad Linux/macOS/ChromeOS y checkpoints firmados anti-ataque).
4. **[`internal/dns/`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/dns):** DNS Guard UDP+TCP (`RFC 7766`), feeds SSRF-safe (`phishing_army`, `stevenblack`, `urlhaus`), DoH/Strict-DoT `X25519MLKEM768` + **ECH RFC 9849**, caché Zero-Race + **Serve-Stale RFC 8767**, Anti-Rebinding, DDR (`RFC 9462`), DNSSEC AD y `.ipv7`.
5. **[`internal/proxy/`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/proxy):** Gateway **SOCKS5 (`RFC 1928`)** Anti-SSRF con carrera dual-stack **RFC 8305 Happy Eyeballs v2**, relay dúplex seguro y `/proxy.pac`.
6. **[`internal/mesh/`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/mesh):** Módulo opcional PQC (`Ed25519 + X25519 + ML-KEM-768`), DPAPI/AES-GCM keystore (`SealSecret`/`OpenSecret`), Inmunidad Colectiva, STUN RFC 5389, malla UDP v2 con anti-replay acotado y loader `wintun.dll` (+ perfiles móviles/tablets/iPads).
7. **[`internal/app/`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/app) & [`cmd/netpulse/main.go`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/cmd/netpulse/main.go):** Dashboard Matrix embebido (`//go:embed web/`), Asistente IA DeepSeek (`21` comandos + Markdown dinámico XSS-free), asistente de dispositivos de red, autodisparadores de integridad residente, API HTTP/SSE anti-CSRF, Win32 Tray (`Shell_NotifyIconW`) y binario único [`dist/NetPulse.exe`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/dist/NetPulse.exe).

---

## 2. Cadencia de Ciclos y Sub-Ciclos (`AGENTS.md`)

- **Periódicos (`schedule`, `40m` / `2400s`):** Regla Anti-Relleno y Diseño Ameno (1 mejora verificada de la hoja de ruta Cibersegurito/NetPulse + test de regresión por ciclo), más Vigilancia Antigravity cada 3er ciclo y descanso obligatorio de `2400s` entre ítems (`TASK.md` Ítems 7–13).
- **Por Necesidad / Ocasionales (`3+1`) / Por Voluntad:** Contención ante regresiones, auditoría completa `go test -v -count=1 ./...` + `GOOS=linux go build ./...` + `git diff --check`, poda de obsoletos e investigación web RFC/Kernel/EDR (`L4S`, `DoQ`, `OHTTP`, `ECH`, `X25519MLKEM768`, `JA4`, `ETW`/`LOLBins`, `Wi-Fi 7/8`).
