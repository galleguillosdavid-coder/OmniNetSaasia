# NetPulse (IPvN7 v2) — Proyecto e Invariantes Globales

## 1. Propósito y Nuevo Norte (`DEC-021` + `DEC-022`)
**NetPulse** unifica rendimiento causal de red y ciberseguridad personal (**"Cibersegurito" Micro-EDR aditivo**) en un runtime nativo único escrito en **Go 1.26.4 Stdlib puro (`0` dependencias externas)** bajo los principios de `kreiger2`:
1. **Diagnóstico Causal 3s (`internal/probe`):** Latencia Gateway vs Internet, Jitter RFC 3550, **Bufferbloat real bajo carga (`A+..F`)**, benchmark DNS encriptado, reachability **QUIC/HTTP3/DoQ (`RFC 9250`)**, Path MTU DF-bit y auditoría Wi-Fi/NIC.
2. **Optimizador & Escudo Windows Zero NetLoss (`internal/shield`):** Tuning TCP/ECN-L4S/RSS/QoS, mapa vivo socket→PID→EXE vía Win32 `iphlpapi.dll`, LAN ARP Radar, Profiles Firewall/Wi-Fi, bloqueo IP firewall, System DNS, PAC Proxy, Autostart y UAC con snapshot previo + sonda de conectividad + auto-rollback automático.
3. **DNS Guard & Proxy Anti-SSRF (`internal/dns`, `internal/proxy`):** UDP+TCP `RFC 7766`, DoH/Strict-DoT sobre TLS 1.3 **`X25519MLKEM768`**, anti-DNS Rebinding (`A/AAAA/SVCB/HTTPS`), DDR, DNSSEC AD, heurística anti-phishing IA/DGA, `.ipv7`, Gateway `SOCKS5` y `/proxy.pac`.
4. **Cripto PQC + Malla/Wintun (`internal/mesh`, módulo opcional):** Keystore AES-256-GCM + Ed25519 + X25519 + `crypto/mlkem` ML-KEM-768, Inmunidad Colectiva, malla UDP cifrada y túnel L3 `wintun.dll` (`LazyDLL`).
5. **Tray Win32 + Dashboard Matrix + CLI (`internal/app`, `cmd/netpulse`):** Binario único `<12 MB` sin Runtime externo ni PyInstaller, con Asistente IA DeepSeek (`21` comandos seguros + Markdown dinámico XSS-free).
6. **Evolución Aditiva "Cibersegurito" (`DEC-022`, Items 7–13 en `TASK.md`):** Persistencia/LOLBins + `WinVerifyTrust`, entropía DNS tunneling/beaconing C2, orquestación/optimización de Antivirus + integridad `hosts`/Root CAs, paridad Multi-OS (Windows/Linux/macOS/ChromeOS) + perfiles móviles/tablets/iPads, asistente de dispositivos de red por necesidad, huella JA4, autodisparadores de integridad y estados persistentes frecuentes anti-regresión ante ataques.

- **Norte estratégico:** [`docs/NUEVO_NORTE_FUNCIONAL.md`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/docs/NUEVO_NORTE_FUNCIONAL.md)
- **Directivas del agente:** [`AGENTS.md`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/AGENTS.md)

## 2. Invariantes Globales Inviolables
1. **Zero NetLoss:** Ninguna mutación de sistema operativo sin `execute=true`, snapshot previo y rollback automático ante pérdida de conectividad.
2. **Modularidad Estricta (`kreiger2`):** Cero funciones `>120` líneas en `cmd/` + `internal/`, orquestadores cortos delegando en subrutinas puras, tablas declarativas y **`Fitness Score = 100/100`**.
3. **Cero Regresiones (`-count=1`):** Todo ítem cierra con `scripts/verify_netpulse.py`, `scripts/fitness_audit.py --target go`, tests Go al 100%, `git diff --check` y sondas empíricas reales in situ.
4. **Comunicación Breve:** Respuestas concisas (3–5 viñetas).
