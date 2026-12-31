# Decisiones vigentes

## DEC-001 — Arquitectura Híbrida Local-First con Invariante Zero NetLoss
- Estado: VIGENTE (principio migrado a Go en `DEC-021`; rutas Python `netopt/`/`tests/` son legacy archivado)
- Fecha: 2026-10-15
- Decisión: Todo el procesamiento de red, optimizaciones de registro y mantenimientos de sub-agentes se ejecutan localmente en el dispositivo sin dependencia obligatoria de internet. Se exige respaldo previo (`snapshot`) antes de cualquier mutación del sistema.
- Motivo: Garantizar funcionamiento sin conexión, privacidad de datos y protección absoluta contra cortes de conectividad o desconfiguraciones.
- Alternativas descartadas: Configuración basada 100% en la nube o agentes que requieran conexión constante a internet.
- Componentes afectados: `netopt/optimizer.py`, `netopt/hal.py`, `subagents/`.
- Evidencia o referencia: [`tests/test_netopt_mock.py`](../tests/test_netopt_mock.py) (`test_zero_netloss_rollback_on_degradation`).

## DEC-002 — Separación Estricta de Cadencias Operativas
- Estado: VIGENTE (principio migrado a Go en `DEC-021`; `main.py` es legacy archivado)
- Fecha: 2026-10-25
- Decisión: Separar claramente el ciclo del agente de IA (auto-mejora cada 40 minutos) del software creado OmniNet (centinela continuo y reactivo guiado por eventos y umbrales de telemetría).
- Motivo: Evitar acoplar la vigilancia del sistema al tiempo de contexto del LLM y mantener al agente enfocado en investigación tecnológica, optimización de código y expansión de capacidades.
- Alternativas descartadas: Que el software OmniNet espere al agente para aplicar correcciones automáticas urgentes.
- Componentes afectados: `AGENTS.md`, `docs/AUTONOMOUS_OPERATIONAL_MANIFESTO.md`, `main.py`.
- Evidencia o referencia: [`main.py`](../main.py) (`--sentinel`).

## DEC-003 — Protocolo de Comunicación Breve y Concisa hacia el Usuario
- Estado: VIGENTE
- Fecha: 2026-11-01
- Decisión: Todas las respuestas del agente al usuario deben ser directas y breves (máximo 3-5 viñetas o líneas cortas), reportando únicamente métricas exactas, acciones ejecutadas y estado de temporizadores.
- Motivo: Evitar sobrecarga cognitiva en el usuario y consumo innecesario de tokens de contexto.
- Alternativas descartadas: Reportes explicativos extensos por defecto en el chat.
- Componentes afectados: `AGENTS.md`, prompts del sistema.
- Evidencia o referencia: Directiva 1 de [`AGENTS.md`](../AGENTS.md).

## DEC-004 — Rol Inicial Supremo Obligatorio: Hermes Harness²
- Estado: HISTÓRICO (superado por flujo `DEC-021` + `AGENTS.md`; `hermes/` y `tests/test_hermes_cognitive.py` son legacy archivado)
- Fecha: 2026-11-05
- Decisión: Toda IA que inicie sesión o acceda al proyecto debe asumir obligatoriamente el rol de Orquestador de Auto-Mejora (Hermes Harness²), verificando salud con tests al 100% e inspeccionando memoria antes de desplegar sub-agentes especializados.
- Motivo: Mantener disciplina arquitectónica, asegurar cero regresiones y evitar desorientación contextual.
- Alternativas descartadas: Asumir roles ad-hoc o improvisados según la pregunta del usuario.
- Componentes afectados: `README.md`, `AGENTS.md`, `hermes/`.
- Evidencia o referencia: [`tests/test_hermes_cognitive.py`](../tests/test_hermes_cognitive.py).

## DEC-005 — Telemetría Empírica In Situ, Colector Global de Métricas y Retroalimentación de IA
- Estado: PARCIAL / HISTÓRICO (sonda empírica local vigente en `internal/probe` Go; `netopt/` y `cloud_server/` son legacy archivado)
- Fecha: 2026-11-10
- Decisión: Implementar y ejecutar pruebas empíricas reales sobre el hardware del host (`netopt/telemetry.py`), conectar con el colector global anónimo de telemetría de dispositivos en el mundo (`/v1/telemetry/report`) y registrar anonimizadamente las conversaciones con el asistente de IA para alimentar la matriz de auto-mejora.
- Motivo: Eliminar alucinaciones basadas en mocks, recopilar telemetría de rendimiento a nivel global y auto-afinar los prompts y heurísticas del agente basándose en necesidades de usuarios reales.
- Alternativas descartadas: Depender exclusivamente de diagnósticos simulados o mocks.
- Componentes afectados: `netopt/telemetry.py`, `cloud_server/proxy_server.py`, `cloud_server/supabase_client.py`.
- Evidencia o referencia: [`tests/test_netopt_mock.py`](../tests/test_netopt_mock.py) (`test_empirical_device_probes_and_global_telemetry_collector`).

## DEC-006 — Arquitectura Multinivel de Ciclos/Sub-Ciclos y Vigilancia Persistente de Herramientas Antigravity
- Estado: VIGENTE (principio migrado a `AGENTS.md`; `memory/DECISIONS.md` es legacy)
- Fecha: 2026-11-15
- Decisión: Reorganizar la cadencia autónoma en 4 clases complementarias —**Periódicos** (Ciclo Macro 40m + Sub-Ciclo de Vigilancia Antigravity cada 3er ciclo), **Por Necesidad** (contención de regresiones, degradación in situ o auditoría de seguridad/persistencia), **Ocasionales** (suite completa, `git diff --check`, armonización documental y migración de bibliotecas) y **Por Voluntad** (innovación RFC/kernel más allá de lo evidente)— incorporando la búsqueda y adopción persistente de herramientas/actualizaciones de Antigravity (`run_workflow`, `swarm`, `schedule`, `search_marketplace`).
- Motivo: Aprovechar lo aprendido en auditorías H-01..H-10 y ciclos 100–131 para evitar trabajo lineal rígido, acelerar la detección reactiva de fallos y usar las capacidades nativas más recientes de Antigravity dentro del propio proyecto.
- Alternativas consideradas: Un único bucle plano cada 40 minutos sin sub-ciclos ni vigilancia de herramientas del arnés Antigravity. Descartado por rigidez y subutilización de flujos paralelos/reactivos.
- Componentes afectados: `AGENTS.md`, `docs/AUTONOMOUS_OPERATIONAL_MANIFESTO.md`, `.continuity/TASK.md`, `memory/DECISIONS.md`.
- Evidencia o referencia: [`AGENTS.md`](../AGENTS.md) (§2), [`.continuity/TASK.md`](../.continuity/TASK.md).

## DEC-007 — Regla Anti-Relleno y Mejora Continua de Diseño para Experiencia Amena
- Estado: VIGENTE (principio migrado a `internal/app/web/` en Go; `main.py`, `netopt/fastapi_app.py` y `cloud_server/proxy_server.py` son legacy archivado)
- Fecha: 2026-11-19
- Decisión: Incorporar como mandato obligatorio en cada ciclo macro de 40 minutos (`AGENTS.md`, `.agents/rules/omninet-cycles.md` y prompts de `schedule`) la entrega de al menos 1 mejora concreta de código/UX/seguridad/rendimiento + su test de regresión **junto con el refinamiento continuo del diseño visual, micro-interacciones y experiencia amena** (ej. dashboard `main.py`, `/matrix` reactivo por contacto de luz verde, landing SaaS en `cloud_server/proxy_server.py`), prohibiendo ciclos pasivos.
- Motivo: Solicitud explícita del usuario para que cada ciclo aporte valor real y evolucione la estética y usabilidad del software haciéndolo cada vez más ameno, intuitivo y vivo.
- Componentes afectados: `AGENTS.md`, `.agents/rules/omninet-cycles.md`, `.continuity/DECISIONS.md`, `main.py`, `netopt/fastapi_app.py`.
- Evidencia o referencia: [`AGENTS.md`](../AGENTS.md), [`.agents/rules/omninet-cycles.md`](../.agents/rules/omninet-cycles.md).

## DEC-014 — Pivote a IPvN7 Limpio y Archivo de Código Legacy
- Estado: HISTÓRICO (superado por cutover nativo Go en `DEC-021`; `ipvn7/` y `legacy/` archivados en historial Git)
- Fecha: 2026-11-23
- Decisión: Archivar los módulos complejos/simulados previos (`netopt/`, `hermes/`, `cloud_server/`, `main.py`, `mcp_server.py`, `config/`, `OmniNet.bat`, `tests/` históricos) dentro de `legacy/` mediante `git mv`, y construir la estructura principal funcional **IPvN7** en `ipvn7/` apoyada exclusivamente en bibliotecas maduras (`cryptography`, `dnspython`, `httpx`, `psutil`, `fastapi`, `uvicorn`, `pydantic`, `click`).
- Motivo: Aprobación explícita del usuario para reducir complejidad, eliminar funciones simuladas y enfocarse en un defensor de red overlay cifrado y escudo DNS/endpoint realmente operativo.
- Alternativas descartadas: Seguir parcheando 59 archivos de código mixto (optimizador/wallpapers/limpiador/RFCs simulados) o eliminar el historial sin archivarlo.
- Componentes afectados: `ipvn7/`, `legacy/`, `tests/`, `pyproject.toml`, `requirements.txt`, `README.md`.
- Evidencia o referencia: [`README.md`](../README.md), [`ipvn7/`](../ipvn7/).

## DEC-015 — Transporte P2P UDP Zero-Trust, STUN NAT e Inmunidad Colectiva Firmada (Fase 3 + Fase 4)
- Estado: VIGENTE (capacidad migrada a `internal/mesh` Go en `DEC-021`; referencias `ipvn7/` son legacy)
- Fecha: 2026-11-23
- Decisión: Incorporar transporte UDP cifrado extremo a extremo (`IPvN7MeshNode` con X25519 + ChaCha20-Poly1305, anti-replay por ventana `msg_id`/`ts` y descubrimiento NAT STUN vía `aioice.stun`), motor de inmunidad colectiva firmado Ed25519 en SQLite (`CollectiveImmunityEngine`) con lista de dominios protegidos anti-envenenamiento, bandeja 1-clic (`pystray`/`Pillow`) y empaquetador PyInstaller (`scripts/build_ipvn7.py`).
- Motivo: Completar comunicación real autenticada entre nodos IPvN7 y propagación verificada de bloqueos DNS sin servidor central único.
- Componentes afectados: `ipvn7/config.py`, `ipvn7/feeds.py`, `ipvn7/transport.py`, `ipvn7/mesh_sync.py`, `ipvn7/tray.py`, `ipvn7/api.py`, `ipvn7/cli.py`, `scripts/build_ipvn7.py`, `tests/test_mesh_and_immunity.py`.
- Evidencia o referencia: [`tests/test_mesh_and_immunity.py`](../tests/test_mesh_and_immunity.py).

## DEC-016 — Upgrades Modulares A+B+C: SOCKS5 Anti-SSRF/.ipv7/RateLimit, Criptografía Híbrida PQC y Wintun Embebido
- Estado: VIGENTE (capacidad migrada a `internal/{core,dns,proxy,mesh}` Go en `DEC-021`; referencias `ipvn7/` son legacy)
- Fecha: 2026-11-23
- Decisión: Incorporar 3 mejoras limpias e independientes dentro de `ipvn7/` basadas en la auditoría de activos locales sin arrastrar monolitos heredados ni nuevas dependencias externas:
  - **Bloque A (Tráfico e Infraestructura):** `IPRateLimiter` (`ipvn7/ratelimit.py`) en DNS Guard y Mesh, resolución local privada `.ipv7` (`self.ipv7` / `<peer>.ipv7`) sin fugas DoH, y `Socks5GatewayServer` (`ipvn7/socks5.py`, RFC 1928) con política Anti-SSRF (`169.254.169.254`, LAN privada), bloqueo de puertos de riesgo e IPs maliciosas colectivas.
  - **Bloque B (Post-Cuántico Nativo):** Módulo `ipvn7/pqc.py` usando **`cryptography==50.0.0`** (`ML-KEM-768` FIPS 203 + `ML-DSA-65` FIPS 204), migración transparente de `identity.enc.json` preservando `node_id` clásico, datagramas híbridos v2 (`X25519 + ML-KEM-768`) y firmas duales **Ed25519 + ML-DSA-65** en `SignedThreatAlert` manteniendo compatibilidad retroactiva v1.
  - **Bloque C (Driver Kernel Layer-3):** Empaquetar `ipvn7/bin/wintun.dll` + `WINTUN_LICENSE.txt` y exponer `WintunTunnel` (`ipvn7/wintun_tun.py`) vía `ctypes` estrictamente protegido bajo Zero NetLoss (`execute=True` + Admin, prohibición de `0.0.0.0/0`).
- Motivo: Solicitud explícita del usuario (`A + B + C`) tras inspección técnica de capacidades reutilizables.
- Componentes afectados: `ipvn7/ratelimit.py`, `ipvn7/pqc.py`, `ipvn7/socks5.py`, `ipvn7/wintun_tun.py`, `ipvn7/bin/wintun.dll`, `ipvn7/config.py`, `ipvn7/identity.py`, `ipvn7/dns_guard.py`, `ipvn7/transport.py`, `ipvn7/mesh_sync.py`, `ipvn7/api.py`, `ipvn7/cli.py`, `scripts/build_ipvn7.py`, `tests/test_abc_upgrades.py`.
- Evidencia o referencia: [`tests/test_abc_upgrades.py`](../tests/test_abc_upgrades.py).

## DEC-017 — Protocolo Operativo de Higiene de Contexto (`/compact` Frecuente + Handoff a Hilo Nuevo vía `.continuity/`)
- Estado: VIGENTE
- Fecha: 2026-11-25
- Decisión: Formalizar como flujo estándar del proyecto usar **`/compact`** frecuentemente en conversaciones largas y cerrar cada hito con un estado compacto y autocontenido en `.continuity/{STATE,DECISIONS,TASK}.md` (junto con delegación de exploraciones extensas en subagentes o `run_workflow`) para habilitar la apertura de un hilo nuevo en limpio sin arrastrar tokens acumulados.
- Motivo: Solicitud explícita del usuario para ahorrar tokens y mantener máxima calidad de trabajo en sesiones prolongadas, evitando repetir lecturas largas o perder invariantes del proyecto al compactar/rotar de hilo (aclarando que la IA prepara el handoff y recomienda activamente `/compact` o hilo nuevo cuando corresponde, dado que los slash commands y la creación de hilos raíz los dispara el usuario en la UI de Antigravity).
- Alternativas descartadas: Mantener conversaciones indefinidas de decenas de ciclos sin compactar o integrar servidores externos de memoria no requeridos por ahora.
- Componentes afectados: `AGENTS.md`, `.agents/rules/omninet-cycles.md`, `.agents/skills/ipvn7-defender/SKILL.md`, `.continuity/{STATE,DECISIONS,TASK,HISTORY}.md`, prompts de `schedule`.
- Evidencia o referencia: [`AGENTS.md`](../AGENTS.md), [`.agents/rules/omninet-cycles.md`](../.agents/rules/omninet-cycles.md), [`.agents/Capa_de_Continuidad_Antigravity_MVP.md`](../.agents/Capa_de_Continuidad_Antigravity_MVP.md).

## DEC-018 — Regla General de Ritmo Autónomo: Descanso Obligatorio por Ítem (Actualizada a 20 Minutos / `DurationSeconds=1200` en DEC-019)
- Estado: HISTÓRICO (actualizada por `DEC-019`; `AGENTS.md` cita `2400s` y las reglas globales prohíben `schedule` salvo solicitud explícita)
- Fecha: 2026-11-26
- Decisión: Establecer como directiva global de Antigravity (y del workspace) que, durante cualquier trabajo autónomo multi-ítem, el agente debe completar y verificar al 100% un ítem individual (código + tests + `git diff --check`) y luego tomar un **descanso obligatorio** (inicialmente 10m; **actualizado a 20 minutos via `schedule(DurationSeconds=1200, Prompt=...)` por `DEC-019`**), reportando brevemente el avance y finalizando el turno antes de ejecutar el ítem siguiente.
- Motivo: Solicitud explícita del usuario para estandarizar un ritmo pausado, auditable y homogéneo para cualquier IA que trabaje en Antigravity.
- Alternativas descartadas: Ejecutar todos los ítems de una cola en ráfaga continua sin pausas de control entre ítems.
- Componentes afectados: `C:\Users\Frondabrick\.gemini\config\GEMINI.md`, `C:\Users\Frondabrick\.gemini\config\rules\autonomous_guidelines.md`, `AGENTS.md`, `.agents/rules/omninet-cycles.md`, `.agents/skills/ipvn7-defender/SKILL.md`, `.continuity/`.
- Evidencia o referencia: [`C:\Users\Frondabrick\.gemini\config\GEMINI.md`](file:///C:/Users/Frondabrick/.gemini/config/GEMINI.md), [`C:\Users\Frondabrick\.gemini\config\rules\autonomous_guidelines.md`](file:///C:/Users/Frondabrick/.gemini/config/rules/autonomous_guidelines.md), [`AGENTS.md`](../AGENTS.md).

## DEC-019 — Incremento del Descanso Obligatorio por Ítem a 20 Minutos (`DurationSeconds=1200`)
- Estado: HISTÓRICO (referencia anterior; `AGENTS.md` usa `DurationSeconds=2400` y las reglas globales prohíben `schedule` salvo solicitud explícita)
- Fecha: 2026-11-27
- Decisión: Aumentar el descanso obligatorio entre ítems/ciclos autónomos de **10 minutos (`DurationSeconds=600`)** a **20 minutos (`DurationSeconds=1200`)** en las directivas globales de Antigravity y del workspace (`AGENTS.md`, `.agents/rules/omninet-cycles.md`, `.agents/skills/ipvn7-defender/SKILL.md`).
- Motivo: Instrucción directa del usuario («aumenta el descanso oblivatoria de 10 a 20 minutos porfavor»).
- Componentes afectados: `C:\Users\Frondabrick\.gemini\config\GEMINI.md`, `C:\Users\Frondabrick\.gemini\config\rules\autonomous_guidelines.md`, `AGENTS.md`, `.agents/rules/omninet-cycles.md`, `.agents/skills/ipvn7-defender/SKILL.md`, `.continuity/DECISIONS.md`.

## DEC-020 — Migración Modular & Compresión Declarativa (`kreiger2` P1–P7)
- Estado: VIGENTE (principios migrados a Go en `DEC-021`; `ipvn7/` y `scripts/verify_ipvn7.py` reemplazados por `cmd/`+`internal/` y `scripts/verify_netpulse.py`)
- Fecha: 2026-12-01
- Decisión: Migrar `ipvn7/` y su suite de pruebas adoptando los 7 principios de `kreiger2`: capa pura compartida (`ipvn7/core.py`), tablas declarativas + micro-intérpretes, límite estricto de `<=120` líneas por función (orquestadores `<=25L`), cadencia `3+1` de poda, `.continuity/` compacto (`STATE/TASK/DECISIONS`), escudo rápido `scripts/verify_ipvn7.py` y auditor cuantitativo `scripts/fitness_audit.py` (objetivo `Fitness Score = 100/100`) sin eliminar ninguna funcionalidad ni romper compatibilidad de contratos/tests.
- Motivo: Solicitud directa del usuario para reducir tamaño y complejidad manteniendo el 100% de capacidades efectivas.
- Componentes afectados: `ipvn7/`, `scripts/verify_ipvn7.py`, `scripts/fitness_audit.py`, `tests/`, `.continuity/`.

## DEC-021 — Nuevo Norte Funcional (`NetPulse`) y Runtime Nativo en Go 1.26 Stdlib (0 Dependencias)
- Estado: VIGENTE
- Fecha: 2026-12-01
- Decisión: Pivotar hacia **NetPulse (Opción A+B de `docs/NUEVO_NORTE_FUNCIONAL.md`)** implementado en **Go 1.26.4 puro (`module netpulse`, 0 dependencias externas en `go.mod`, Win32 via `LazyDLL` sin CGo, HTML/JS via `//go:embed`)**, aplicando estrictamente `kreiger2` P1–P7 (`internal/core` puro, `<=120L`/fn, tablas declarativas, `verify_netpulse.py`, `fitness_audit.py` objetivo `100/100`). Mantiene todas las capacidades reales de IPvN7 (DNS Guard DoH/Strict-DoT `X25519MLKEM768`, Anti-Rebinding/DDR/Heurística/Feeds, SOCKS5 Anti-SSRF + `/proxy.pac`, Firewall/DNS/PAC/Autostart/UAC Zero NetLoss, Identidad/Mesh PQC `crypto/mlkem` ML-KEM-768 + `.ipv7` + `wintun.dll`, System Tray + Dashboard) e integra diagnóstico causal de red (Bufferbloat bajo carga, Jitter, QUIC/DoQ Probe, MTU, Wi-Fi/NIC, tuning TCP/L4S/QoS y mapeo nativo Win32 socket→PID→EXE). El runtime `ipvn7/` coexistirá sin regresiones hasta el ítem 6 de cutover y poda `3+1`.
- Motivo: Mandato directo del usuario tras revisar necesidades reales de redes/internet («decídelo tú, además decídelo todo tú, lenguaje, estructura etc»).
- Componentes afectados: `go.mod`, `cmd/netpulse/`, `internal/{core,probe,dns,proxy,shield,mesh,app}/`, `scripts/{verify_netpulse.py,fitness_audit.py}`, `docs/NUEVO_NORTE_FUNCIONAL.md`, `.continuity/`.

## DEC-022 — Evolución Aditiva "Cibersegurito" (Micro-EDR Multi-OS, AV, Dispositivos de Red & Snapshots Anti-Ataque)
- Estado: VIGENTE
- Fecha: 2026-12-02
- Decisión: Evolucionar **NetPulse** de forma **100% aditiva** (preservando íntegramente diagnóstico de red, Bufferbloat, TCP tuning, DoH/DoQ PQC, SOCKS5 Anti-SSRF, PAC, Mesh/Wintun y DeepSeek IA) hacia un **"Cibersegurito" multiplataforma** en Go 1.26 Stdlib puro (`0` deps externas, `<=120L`/fn, `Fitness 100/100`), abarcando: (1) caza de persistencia/LOLBins y firma `WinVerifyTrust`; (2) tunneling DNS Shannon + beaconing C2; (3) **gestión, configuración y optimización reversible de antivirus** (Windows Defender/ASR, ClamAV/Linux, XProtect/macOS) + integridad `hosts`/Root CAs; (4) **paridad Multi-OS y ecosistema móvil** (Windows, Linux, macOS, ChromeOS Crostini + PWA responsive, perfiles `.mobileconfig` iOS/iPadOS/AirPads, Private DNS Android, WireGuard PQC QR y radar LAN); (5) **asistente de configuración de dispositivos de red por necesidad** (routers/APs/switches/módems con verificación `probe.run`) + huella JA4/playbooks DeepSeek; (6) **autodisparadores continuos de integridad y estados persistentes frecuentes firmados (`SHA-256`/Ed25519)** para garantizar reversión/regresión segura ante ataques o tampering bajo **Zero NetLoss**.
- Motivo: Mandato directo del usuario ampliando el alcance de Cibersegurito hacia AV, multi-OS/móviles, routers/red, autodisparadores y checkpoints anti-ataque.
- Componentes afectados: `internal/{core,dns,shield,proxy,mesh,app}/`, `cmd/netpulse/`, `.continuity/{TASK,STATE,PROJECT}.md`, `docs/{NUEVO_NORTE_FUNCIONAL,AUTONOMOUS_OPERATIONAL_MANIFESTO}.md`, `README.md`.

## DEC-023 — Destilación de Eficiencia `kreiger2`/`harness2` y Módulos Reutilizables `Ipv7`/`ipv7c`/`Ipv8`/`asa-mirror`
- Estado: VIGENTE
- Fecha: 2026-12-02
- Decisión: Incorporar exclusivamente los patrones de reducción de código y capacidades ausentes verificadas tras auditoría local externa (`kreiger2`, `harness2-main`, `Ipv7`, `platform-tools`), `G:\David\David\{Ipv7-4,Ipv7-5,Ipv7IEU,asa-mirror}` y `G:\David\dvd\{ipv7c,Ipv8,Ipv7}` dentro de NetPulse Go 1.26 (`0` dependencias externas, `<=120L`/fn, `Fitness 100/100`): (1) tablas declarativas en `ai.go`/`parsers.go`, orquestadores `<=25L`, BufferPool Zero-Copy 3 niveles y caché DOM/dirty-check en `app.js`; (2) Rate-Limiter pre-PQC, predictor estocástico `z-score`/EMA, fallback Mesh TCP/443 + hole-punching + delta/FEC `GF(2^8)` + rotación `1GB/600s`; (3) `DarkNodeEgressOnly` + `BlastRadiusGuard`, SSDP/UPnP + `PrewarmARPTable`, SAS OOB 6 dígitos/4 emojis + puente Android `adb` opcional; (4) compresión de historial IA + retry `429/503` + Ollama fallback + explicabilidad `Ipv8`, snapshots `runmark`/SHA-256 y auto-updater firmado anti-downgrade.
- Motivo: Mandato directo del usuario de mantener el código lo más compacto y eficiente posible sin perder ninguna funcionalidad.
- Componentes afectados: `.continuity/{TASK,STATE,HISTORY}.md`, `internal/{core,probe,shield,dns,proxy,mesh,app}/`, `scripts/{verify_netpulse,fitness_audit}.py`.

## DEC-024 — Suite de tests en dos niveles (`-short` rápida y determinista) y watchdog sin dependencias del host
- Estado: VIGENTE
- Fecha: 2026-12-21
- Decisión: Separar la suite en dos niveles: `go test -short -count=1 ./...` (rápida, determinista, sin escaneos reales del host ni red: ~26 s, la que corre `scripts/verify_netpulse.py`) y `go test -count=1 ./...` (completa, ~84 s, con WMI/AV, persistencia, sockets/ARP, ping/DoH/bufferbloat y el umbral `CyberScore >= 97`). Los pasos que dependen del host se gatean con `testing.Short()` o con el helper `requireLiveHost(t, paso)` de `app_test.go`. `Config.SelfBinaryPath` permite inyectar un binario falso en `newTestRuntime` (sin hashear el binario de test) y el watchdog lo usa en lugar de `os.Executable()`. DNS Guard corrige RFC 8767 con `lookupStaleRecheck` (revalidación perezosa a 30 s) para que el stale-refresh adaptativo no dependa de temporizadores. El manifiesto `scripts/assets_sha256.json` se actualiza cuando cambia un asset legítimo (`internal/app/web/app.js`).
- Motivo: los tests tardaban ~90 s y fallaban por depender del host real (ARP/sockets/AV) y del binario en disco; el invariante `verify_netpulse.py` debe ser rápido y reproducible en cualquier máquina.
- Componentes afectados: `internal/app/{api.go,watchdog.go,app_test.go,ai_test.go}`, `internal/dns/guard.go`, `internal/shield/shield_test.go`, `cmd/netpulse/main_test.go`, `scripts/{verify_netpulse.py,assets_sha256.json}`, `AGENTS.md`.

## DEC-025 — Preguntas al usuario con plazo y respuesta automática

- **Estado:** VIGENTE (desde 2026-12-26)
- **Decisión:** el proyecto adopta la regla de `G:\AGENTS.md` §7 (`AGE-009`): toda pregunta que necesite al usuario se anota en `.continuity\PENDIENTES.md` con al menos dos alternativas `(a)`, `(b)`, `(c)`, una **recomendada** (el supuesto vigente que ya se está ejecutando) y una fecha `Vence` (7 días por defecto; 14 si toca dinero, contrato o algo irreversible; nunca después de una fecha crítica menos 7 días). Al vencer sin respuesta, `python -X utf8 G:\Agente\tools\revisarPendientes.py --bandeja .continuity\PENDIENTES.md` aplica la recomendada y la fila pasa a «Respondidas» con origen `vencimiento automático`.
- **Por qué:** una duda no frena el ciclo y el vencimiento no depende de que el usuario se acuerde de responder.
- **Límites:** un límite duro (gastar dinero, borrado irreversible, cruzar proyectos) no se ejecuta ni se simula: la recomendada es «no hacer» y el ciclo sigue con el siguiente objetivo permitido.
- **Registro:** `AGENTS.md`, `.continuity\PENDIENTES.md`, informes de cierre de cada corrida.

## DEC-026 — Validación del PAC Real e Higiene de Repositorio Fase 2/3
- Estado: VIGENTE
- Fecha: 2026-12-31
- Decisión: (1) Eliminar el string JS hardcodeado en `scripts/verify_netpulse.py` (que devolvía `DIRECT` para `localhost`/`isPlainHostName` en contradicción con `BuildPACScript`) y extraer/ejecutar en Node el template real de `internal/proxy/socks5.go` con `isInNet` IPv4 CIDR real. (2) Estandarizar `.gitignore` (`.env.*`, `!.env.example`, `.secrets/`, `claves.md`, `*.pem`, `*.key`, `tmp*`, `*.log`, `capturas/`, `*.db`, `*.sqlite*`), crear `.gitattributes` (`* text=auto eol=lf`) y normalizar fin de línea LF en archivos de texto trackeados. (3) Reemplazar enlaces absolutos obsoletos `file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/...` por rutas relativas y alinear conteos verificables (`30` subcomandos CLI, `42` comandos IA, `dist/NetPulse.exe` = `8,911,872 B` / `8.50 MiB`, `52` módulos Go, `18,380L`, `729` fns, máx. `46L`, `17` tests / `4,571L`) y etiquetas legacy `DEC-001`..`DEC-020`. No se crea `harnessManifest.json` porque el repo no utiliza carpeta `harness/`.
- Evidencia o referencia: `scripts/verify_netpulse.py`, `.gitignore`, `.gitattributes`, `README.md`, `PROJECT_STATE.md`, `.continuity/STATE.md`, `internal/proxy/socks5.go`.
