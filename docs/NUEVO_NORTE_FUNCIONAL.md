# Norte Funcional Oficial — NetPulse + Evolución "Cibersegurito" (`DEC-021` + `DEC-022`)

> **Estado actual:** La migración completa hacia **Go 1.26.4 Pure Stdlib (`0` dependencias externas)** finalizó en los Ítems 1–6 (`Fitness Score 100/100`), y el proyecto entra ahora en su fase aditiva **"Cibersegurito" (`DEC-022`, Ítems 7–11 en `.continuity/TASK.md`)** sin eliminar ninguna función existente de diagnóstico, optimización ni privacidad PQC.

---

## 1. Síntesis Histórica de la Decisión (`DEC-021`)

Originalmente convivieron dos prototipos Python (`ipvn7/` y `legacy/netopt/`). En el Ítem 6 (2026-12-02) ambos fueron reemplazados y archivados en historial Git, unificando el producto en un binario nativo único [`dist/NetPulse.exe`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/dist/NetPulse.exe) bajo `kreiger2`:

1. **Diagnóstico Causal 3s (`internal/probe`):** Bufferbloat bajo carga (`A+..F`), IETF `ResponsivenessRPM`, Gateway vs Internet RTT, Jitter RFC 3550, DoH HTTP/2 Warm vs Cold PQC `X25519MLKEM768`, QUIC/HTTP3/DoQ (`RFC 9250`) y Path MTU DF-bit.
2. **Optimizador & Escudo Windows Zero NetLoss (`internal/shield`):** Tuning TCP/ECN-L4S/RSS/QoS, socket→PID→EXE (`iphlpapi.dll` + `CreateToolhelp32Snapshot`), clasificación de wildcard listeners `0.0.0.0/::`, LAN ARP Radar + Gateway MAC Pinning por SSID, System DNS, PAC, Firewall IP Blocker, Autostart y UAC con snapshot previo y auto-rollback.
3. **DNS Guard & Proxy Anti-SSRF (`internal/dns`, `internal/proxy`):** UDP+TCP `RFC 7766`, DoH/Strict-DoT `X25519MLKEM768` + ECH `RFC 9849`, Serve-Stale `RFC 8767`, Anti-Rebinding, DDR (`RFC 9462`), DNSSEC AD, heurística phishing/DGA, Feeds 3/3, `.ipv7`, `SOCKS5` `RFC 8305` Happy Eyeballs v2 Anti-SSRF y `/proxy.pac`.
4. **Cripto PQC + Malla/Wintun (`internal/mesh`):** Keystore DPAPI/AES-256-GCM + Ed25519 + X25519 + `ML-KEM-768` (`crypto/mlkem`), Inmunidad Colectiva, STUN, Malla UDP v2 y loader `wintun.dll`.
5. **UI Matrix + Tray Win32 + Asistente DeepSeek (`internal/app`, `cmd/netpulse`):** Dashboard `//go:embed`, SSE en vivo, Tray nativo y Asistente IA DeepSeek (`21` comandos cerrados + renderizado Markdown dinámico XSS-safe).

---

## 2. Qué Pide Internet y la Ciberseguridad Personal (Investigación Web 2025–2026)

La industria y los usuarios en Windows 11, hogares conectados y trabajo remoto cambiaron de prioridad:

| Tendencia / Dolor Real Hoy | Qué Está Pasando en el Mundo (Evidencia Web) | Implicación Directa para Nuestra App |
| :--- | :--- | :--- |
| **1. Determinismo > Ancho de Banda (*Bufferbloat* & L4S)** | Planes de 500–1000 Mbps se sienten lentos en llamadas, escritorio remoto y gaming por **bufferbloat** (colas enormes en router/módem que disparan el ping de `15 ms` a `300+ ms` bajo carga). **L4S (RFC 9330/9331/9332)** + ECN y **SQM (FQ-CoDel/CAKE)** en routers + tuning Windows 11 24H2 son el estándar actual. | **Ningún optimizador Windows arregla el router solo** (prometerlo sería "snake-oil"). El valor real es **medir exactamente dónde muere la latencia** (Wi-Fi vs PC vs Router Bufferbloat vs ISP vs DNS) + aplicar solo ajustes Windows que sí sirven (autotuning, ECN, RSS, apagar ahorro de energía NIC / Green Ethernet, detectar ruido de Windows Update/OneDrive). |
| **2. Wi-Fi 7 (MLO), HTTP/3 QUIC & Fricción de Stack** | **Windows 11 24H2+** integra Wi-Fi 7 (**MLO**, canales 320 MHz), **QUIC / HTTP/3** (0-RTT y migración Wi-Fi↔datos) y **AutoDoH/DoT nativo**. Pero routers viejos, DPI del ISP, fallo de UDP/443 o ahorro de energía rompen estabilidad sin avisar. | Diagnóstico en segundos de capacidades reales (¿UDP/QUIC pasa limpio? ¿MTU blackhole? ¿Wi-Fi cae a 2.4 GHz o tiene ahorro eléctrico? ¿Windows AutoDoH está activo pero bloqueado?). |
| **3. Redes Domésticas Planas (*Flat Network*) y Trabajo Remoto** | El PC de trabajo comparte subred LAN sin segmentación con Smart TVs, cámaras e IoT baratos; en teletrabajo o PyME no hay visibilidad (*"No puedes arreglar lo que no ves"*): si falla una app, nadie sabe si es LAN, router, ISP o proceso local saturando subida. | **Radar de Red & Visibilidad en Vivo sin jerga:** qué dispositivos nuevos aparecieron en tu LAN (alertas ARP/gateway), qué procesos de tu PC están abriendo sockets externos o saturando ancho de banda ahora mismo. |
| **4. Phishing GenAI, Agentes IA Locales y Riesgo de Egreso** | Los atacantes usan **phishing hiper-personalizado generado por IA** con dominios desechables que viven pocas horas (las listas estáticas llegan tarde). Además, los **navegadores agénticos, extensiones, scripts `node`/`python` y servidores MCP** corren con sesiones/cookies reales del usuario (riesgo de *Indirect Prompt Injection*, robo de `.env`, llamadas a metadata cloud/SSRF y exfiltración silenciosa). | Nuestra combinación única (**heurística DNS DGA/homógrafos + Anti-SSRF SOCKS5/PAC + auditoría `psutil` de procesos/carpetas temporales**) encaja perfecto como **Guardián de Egreso Zero-Trust en el endpoint**, si la hacemos legible y accionable en 1 clic. |
| **5. PQC (`X25519MLKEM768`), DoQ (RFC 9250) y Privacidad de Metadatos (OHTTP RFC 9458)** | Navegadores, Chrome/Edge, Go 1.24+, OpenSSL 3.5+ y CDNs ya activaron por defecto intercambio híbrido post-cuántico **TLS `X25519MLKEM768` (RFC 10024)**. DNS cifrado migra de UDP/53 a **DoH3 / DoQ (`RFC 9250`)** con 0-RTT; y **OHTTP (`RFC 9458`)** desacopla IP de destino. | En vez de inventar un formato propio aislado de malla P2P, aporta muchísimo más **auditar y forzar privacidad real hacia internet** (DoH/DoQ real, bloqueo de fallback a puerto 53 / DDR `_dns.resolver.arpa`, verificación ECH/PQC hacia afuera). |
| **6. Fatiga de "Boosters" y Complejidad Innecesaria** | Los usuarios desconfían de "limpiadores mágicos" pesados con 40 botones, hacks agresivos de registro y procesos residentes que consumen RAM/CPU o rompen conectividad. | Principio **`kreiger2` + Zero NetLoss**: app ultracompacta (`< 5,000` líneas), rápida, cero humo, cambios 100% reversibles con explicación honesta de qué depende del PC y qué depende del router/ISP. |

---

## 3. Tres Opciones Concretas de "Nuevo Norte" para Elegir

Podemos orientar la migración final (`ipvn7/` + lo valioso de `legacy/netopt/`) hacia **uno de estos 3 nortes claros** (ordenados por impacto funcional inmediato):

### Opción A (Recomendada): **"NetPulse + Guardián de Egreso" — Estabilidad Real de Internet + Defensa Activa Día-1**
> *El asistente definitivo para quien teletrabaja, juega o desarrolla en Windows y quiere que su internet **no se trabe ni filtre datos**, explicado claro en 3 segundos.*

- **Qué unifica:**
  1. **Diagnóstico causal honesto en 1 clic ("¿Por qué va lento ahora?"):** separa en vivo **PC / Wi-Fi / LAN** (`ping gateway`, banda/señal/ahorro NIC, procesos saturando sockets) vs **Router Bufferbloat** (latencia en reposo vs bajo carga + grado `A+..F` + guía real si el problema es SQM en el router) vs **DNS & ISP** (latencia DoH/DoQ/QUIC, bloqueo puerto UDP 443, MTU DF-bit).
  2. **Afinado Windows seguro (`Zero NetLoss`) importado limpio desde `legacy/netopt`:** solo ajustes probados (Autotuning, ECN/L4S capability, RSS, desactivar throttling multimedia, benchmark de DNS más rápido DoH/DoT/DoQ) con snapshot y auto-rollback.
  3. **Protección automática sin peer cards:** DNS cifrado + heurística anti-phishing IA + PAC/SOCKS5 Anti-SSRF + alerta de dispositivos LAN nuevos/ARP spoofing + vista clara de procesos en segundo plano abriendo conexiones externas raras.
- **Qué se poda o pasa a extra opcional:** Se elimina el peso muerto de `subagents/` (limpiadores/drivers/desinstaladores) y se deja la malla P2P `Wintun`/ICE/SQLite como módulo opcional apagado por defecto (o se simplifica al mínimo).

---

### Opción B: **"Egress & AI Guard" — Cortafuegos Inteligente de Salida para PCs con IAs, MCP, Dev y Navegadores**
> *Enfoque 100% seguridad moderna de endpoint (2026): controlar qué sale de tu PC (apps, scripts, extensiones, agentes), bloquear phishing/SSRF y proteger sesiones.*

- **Qué potencia:**
  1. **Inspector en vivo por Proceso & Dominio (`psutil` + DNS + SOCKS5):** ver qué app (`chrome.exe`, `python.exe`, `node.exe`, procesos en `\Temp\`) está conectándose adónde, con alertas ante ráfagas automatizadas, DGA o intentos hacia IPs internas/cloud metadata (`169.254.169.254`, `192.168.*`, NAT64).
  2. **Modo estricto para Navegadores y Agentes (`SOCKS5` + `/proxy.pac`):** perfil dedicado para aislar agentes/navegadores hacia listas blancas o fuera de LAN/SSRF/puertos críticos (`22, 445, 3389...`).
  3. **DNS Cifrado Strict (DoH/DoQ/DNSSEC) + Anti-Phishing IA.**
- **Qué se poda:** Malla P2P overlay, túnel L3 Wintun, ICE/STUN, SaaS cloud proxy y mantenimiento genérico de PC.

---

### Opción C: **"Zero-Config P2P Tunnel" — VPN Mesh Privada Post-Cuántica (estilo Tailscale ligero)**
> *Enfoque 100% conectividad segura entre tus propios dispositivos (casa ↔ oficina ↔ servidor) con `Wintun` + `ML-KEM-768` + `.ipv7` DNS.*

- **Qué potencia:**
  1. **Onboarding sin fricción:** emparejamiento rápido por enlace/código corto QR/SAS en lugar de manipular JSON manuales.
  2. **Túnel L3 Wintun nativo + NAT Traversal + Exit Node doméstico:** usar la IP/DNS seguro de tu casa cuando viajas en Wi-Fi público.
- **Trade-off real:** Requiere algún mecanismo de encuentro/coordinación (relay STUN/DERP ligero o dominio dinámico) si los dos PCs están tras CGNAT/NAT simétrico; si usas la app en un solo PC hoy, este norte entrega menos valor diario que A o B.

---

## 4. Cómo Impactaría en la Simplificación (`kreiger2`)

Cualquiera sea el Norte elegido (**especialmente Opción A o Opción B**), la migración da un salto enorme en **simplicidad y efectividad**:

1. **Adiós esquizofrenia arquitectónica:** Hoy la carpeta raíz mezcla `ipvn7/` (`11.6k L`), `legacy/` (`26k L`) y conceptos incompatibles. Elegir un norte permite dejar **un núcleo limpio de ~4,500–6,500 líneas** donde cada módulo se explica en una frase.
2. **UI orientada a decisiones, no a 40 widgets:**
   - En lugar de mostrar métricas sueltas (counters de handshake QUIC/SAS/telemetry por separado), la UI abre con **3 preguntas claras**:
     1. *¿Cómo está mi conexión ahora y por qué?* (Wi-Fi / Bufferbloat / DNS / MTU / QUIC)
     2. *¿Qué se está conectando desde mi PC y mi red local?* (Procesos salientes + Dispositivos LAN)
     3. *¿Qué protecciones o mejoras seguras puedo activar en 1 clic?* (`DNS Cifrado`, `Anti-Phishing + PAC`, `Afinado TCP/L4S/QoS`, `Todo reversible`)
3. **Mismas invariantes fuertes:** Todo sigue cubierto por **Zero NetLoss**, **core puro en `ipvn7/core.py`**, **`scripts/verify_ipvn7.py` (<5s)**, **`scripts/fitness_audit.py` (meta `100/100`)**, **0 funciones `>120L`** y sondas empíricas reales.

---

## 5. Puntos Clave para Definir Juntos Antes de Tocar Código

Para fijar el rumbo exacto en nuestra conversación, definamos estas 5 decisiones rápidas:

1. **¿Qué Norte te resuelve más vida real hoy?** (`Opción A: Salud de Red/Latencia + Defensa Día-1`, `Opción B: Seguridad de Salida Apps/IA/Navegador`, `Opción C: Túnel P2P entre mis equipos`, o una combinación concreta).
2. **¿Usarás la app en 1 solo PC (tu Windows principal) o entre varios dispositivos remotos tuyos?** *(Define si la malla P2P/Wintun es corazón de la app, extra opcional, o se archiva).*
3. **¿Quieres absorber lo mejor de `legacy/netopt/`** (diagnóstico Bufferbloat bajo carga + ajuste TCP/ECN-L4S/QoS/NIC Windows reversible) **dentro de la app migrada?**
4. **¿Cómo prefieres interactuar con ella a diario?** (Bandeja de sistema minimalista + Dashboard web local 1-clic, o más orientada a monitoreo silencioso en segundo plano que solo avisa si hay problemas).
5. **¿Deseas incluir observabilidad básica de IA / procesos locales** (ver qué scripts, navegadores o herramientas de IA están enviando tráfico fuera de lo normal) **o mantener el foco clásico de red/DNS/Wi-Fi?**

---

## 6. Decisión Final Adoptada (Autorizada en Chat)

Por mandato directo del usuario (*«decídelo tú, lenguaje, estructura, etc.»*), el proyecto adopta el siguiente rumbo oficial (`DEC-021`):

- **Norte Funcional (`NetPulse = Opción A + Guardián de Egreso B`):**
  1. **Diagnóstico Causal 3s (`probe`):** Latencia Gateway vs Internet, Jitter RFC 3550, **Bufferbloat real bajo carga (`A+..F`)**, benchmark DNS encriptado, reachability **QUIC/HTTP3/DoQ (`RFC 9250`)**, Path MTU DF-bit y auditoría Wi-Fi/NIC Power-Save.
  2. **Optimizador Windows/OS Zero NetLoss (`shield`):** Tuning TCP/ECN-L4S/RSS/QoS, System DNS, PAC Proxy, Firewall IP Blocker y Autostart, siempre con snapshot previo, sonda TCP de conectividad y auto-rollback automático.
  3. **Guardián de Egreso y DNS Día-1 (`dns` + `proxy` + `shield`):** DNS Guard UDP/TCP `RFC 7766` + DoH/Strict-DoT sobre TLS 1.3 **PQC nativo (`X25519MLKEM768`)**, bloqueo Rebinding/DDR (`A/AAAA/SVCB/HTTPS`), heurística anti-phishing IA/DGA, `SOCKS5` Anti-SSRF + `/proxy.pac`, **radar LAN/ARP** y **mapa vivo de sockets→PID→ejecutable Windows (`iphlpapi.dll`)** para detectar apps/scripts/agentes salientes anómalos.
  4. **Criptografía PQC + Malla/Wintun (`mesh`, módulo opcional):** Keystore cifrado AES-256-GCM + Ed25519 + X25519 + **`crypto/mlkem` ML-KEM-768**, `.ipv7` local y soporte `wintun.dll` sin estorbar al usuario de 1 solo PC.
- **Lenguaje & Stack (`Go 1.26.4` Pure Stdlib + `//go:embed` UI):**
  - **0 dependencias externas en `go.mod`** (inmune a supply-chain, compilación offline `<2s`, binario único `~8–10 MB`, `~15 MB` RAM, TLS `X25519MLKEM768`, `crypto/mlkem`, `crypto/hkdf` y `crypto/pbkdf2` nativos en stdlib Go 1.26, syscalls Win32 puros sin CGo/PyInstaller).
- **Estructura Modular `kreiger2` (`<=120L`/función, `Fitness 100/100`):**
  - `cmd/netpulse/main.go` + `internal/{core,probe,dns,proxy,shield,mesh,app}` + `internal/app/web/{index.html,app.js}`.
  - Migración *Strangler-Fig* completada en 6 ítems + Ciclos #1–#8 (`0` deps externas, poda total de Python/legacy).

---

## 7. Evolución Aditiva "Cibersegurito" (`DEC-022`, Ítems 7–13 en `TASK.md`)

> **Conclusión de investigación técnica 2025–2026:** NetPulse evoluciona hacia un **"Cibersegurito" integral multi-dispositivo (Micro-EDR + Gestor AV + Asistente de Red + Auto-Integridad)** en Go 1.26 Pure Stdlib preservando al 100% sus funciones actuales de red, optimización, PQC e IA:

| Pilar "Cibersegurito" | Capacidad Aditiva (`Zero NetLoss`) | Módulos Impactados |
| :--- | :--- | :--- |
| **1. Persistencia, LOLBins & Firmas (`Item 7`)** | Auditoría de `Run`/`RunOnce`, Startup y Tareas Programadas con abuso de LOLBins (`powershell`, `mshta`, `rundll32`, `certutil`) + verificación nativa Authenticode vía `wintrust.dll` `WinVerifyTrust` (`LazyDLL`). | `internal/shield`, `cmd/netpulse` |
| **2. Tunneling DNS & Beaconing C2 (`Item 8`)** | Detección pura por entropía Shannon en subdominios Base32/64/Hex, picos `NXDOMAIN` y detector de ritmo temporal (beaconing C2) sin afectar latencia ni CDN legítimas. | `internal/core`, `internal/dns` |
| **3. Gestión Antivirus & Integridad Host (`Item 9`)** | Gestión, configuración y optimización reversible de AV/EDR (Windows Defender/ASR, ClamAV Linux, XProtect macOS) + auditoría `hosts`, Root CAs (`crypt32.dll`) y listeners `445`/`3389`/`135`. | `internal/shield` |
| **4. Multi-OS & Ecosistema Móvil/Tablets (`Item 10`)** | Paridad `windows`/`linux`/`darwin`/ChromeOS Crostini + UI PWA móvil, perfiles `.mobileconfig` (iOS/iPadOS/AirPads/macOS), Private DNS DoT (Android), WireGuard PQC QR y radar LAN móvil/IoT. | `internal/shield`, `internal/app`, `internal/mesh` |
| **5. Dispositivos de Red, JA4 & IA (`Item 11`)** | Asistente de routers/APs/switches/módems por necesidad (*Gaming*, *Teletrabajo*, *Hogar IoT*, *Privacidad*) con verificación `probe.run`, huella JA4/TLS y playbooks DeepSeek `av.*`/`router.*`/`defense.*`. | `internal/proxy`, `internal/app` |
| **6. Autodisparadores & Checkpoints (`Item 12`)** | Autodisparadores continuos de integridad por evento/intervalo + estados persistentes frecuentes firmados (`SHA-256`/Ed25519) para reversión/regresión segura ante ataques o tampering. | `internal/app`, `internal/shield`, `internal/mesh` |
| **7. Cibersegurito Score (`Item 13`, `3+1`)** | Puntuación unificada en UI Matrix, builds multi-OS, estrés/fuzzing, poda `<=120L`/fn (`100/100`) y verificación Chrome/CLI in situ. | `internal/app`, `scripts/` |

