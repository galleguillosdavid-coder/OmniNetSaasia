# NetPulse (IPvN7 v2) — Ciberseguridad Personal, Diagnóstico Causal & Zero NetLoss

**NetPulse** es un ejecutable único nativo en **Go 1.26.4 Pure Standard Library (`0` dependencias externas)** diseñado bajo los principios `kreiger2`: núcleo puro, funciones `<=120` líneas, tablas declarativas, escudo de verificación rápido y **Fitness Score `100/100`**.

> Norte estratégico y hoja de ruta aditiva **"Cibersegurito" (`DEC-021` + `DEC-022`)** documentados en [`docs/NUEVO_NORTE_FUNCIONAL.md`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/docs/NUEVO_NORTE_FUNCIONAL.md) y [`.continuity/TASK.md`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/.continuity/TASK.md).

## Arquitectura Modular (`cmd/` + `internal/`)

| Paquete | Responsabilidad |
| :--- | :--- |
| [`internal/core/`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/core) | IPs canónicas/SSRF, NAT64 `64:ff9b::/96`, DNS wire/SVCB/ECH/TTL real, heurística phishing/DGA, diagnóstico causal `DiagnoseCausalBottleneck` y rate limiter acotado |
| [`internal/probe/`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/probe) | Sonda causal: Gateway vs Internet RTT, Jitter RFC 3550, **Bufferbloat bajo carga (`A+..F`) + IETF `ResponsivenessRPM`**, benchmark UDP/DoH HTTP/2 Warm/Cold `X25519MLKEM768`, **QUIC/HTTP3/DoQ (`RFC 9250`)** y Path MTU DF-bit |
| [`internal/shield/`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/shield) | Win32 nativo (`iphlpapi.dll` socket→PID→EXE + wildcard listeners), LAN ARP Radar + **Zero-Trust Gateway MAC Pinning por SSID**, Wi-Fi/Firewall/TCP stack, tuning Zero NetLoss, System DNS, PAC WinINET, Autostart y UAC |
| [`internal/dns/`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/dns) | DNS Guard UDP+TCP (`RFC 7766`), feeds SSRF-safe + reglas custom, DoH/Strict-DoT TLS 1.3 **`X25519MLKEM768`** + **ECH `RFC 9849`**, caché Zero-Race + **Serve-Stale `RFC 8767`**, Anti-Rebinding, DDR (`RFC 9462`), DNSSEC AD y `.ipv7` |
| [`internal/proxy/`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/proxy) | Gateway **SOCKS5 (`RFC 1928`)** Anti-SSRF/puertos de riesgo con **Happy Eyeballs v2 (`RFC 8305`)** + generador `/proxy.pac` |
| [`internal/mesh/`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/mesh) | Keystore DPAPI/PBKDF2-AES-256-GCM (`SealSecret`/`OpenSecret`), identidad **Ed25519 + X25519 + ML-KEM-768** (`crypto/mlkem`), STUN RFC 5389, Inmunidad Colectiva, Malla UDP v2 y `wintun.dll` |
| [`internal/app/`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/app) | UI web Matrix embebida (`//go:embed web/`), Asistente IA DeepSeek (`21` comandos + Markdown dinámico XSS-safe), API HTTP/SSE anti-CSRF y Tray nativo Win32 (`Shell_NotifyIconW`) |
| [`cmd/netpulse/main.go`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/cmd/netpulse/main.go) | Binario único (`dist/NetPulse.exe`, ~7.8 MiB) con CLI de 21 subcomandos |

## Uso rápido

```powershell
# Compilar binario único Windows (0 dependencias externas)
go build -ldflags "-s -w" -o dist/NetPulse.exe ./cmd/netpulse

# Iniciar bandeja de sistema + dashboard web (http://127.0.0.1:8770/) + DNS Guard + SOCKS5
.\dist\NetPulse.exe tray

# Diagnóstico causal completo L1-L7 (Bufferbloat, QUIC/DoQ, MTU, sockets)
.\dist\NetPulse.exe diagnose

# Plan de optimización TCP/ECN/QoS/AutoDoH (simulado por defecto; --execute aplica con rollback)
.\dist\NetPulse.exe optimize
.\dist\NetPulse.exe rollback --all --execute

# Seguridad DNS, SOCKS5 Anti-SSRF y Cripto Post-Cuántica (ML-KEM-768 + X25519MLKEM768)
.\dist\NetPulse.exe dns-health
.\dist\NetPulse.exe check paypa1-secure.top
.\dist\NetPulse.exe socks5-test 169.254.169.254 80
.\dist\NetPulse.exe pqc-health
.\dist\NetPulse.exe tunnel
```

## Verificación y Fitness (`100/100`)

```powershell
python scripts/verify_netpulse.py
python scripts/fitness_audit.py --target go
```
