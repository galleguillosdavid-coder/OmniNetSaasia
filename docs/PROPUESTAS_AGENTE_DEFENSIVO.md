# Propuestas de Evolución — Agente Defensivo de Nueva Generación (NetPulse + Cibersegurito)
_Fecha: 2026-12-02 · Alineado con [`NUEVO_NORTE_FUNCIONAL.md`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/docs/NUEVO_NORTE_FUNCIONAL.md), `DEC-021`, `DEC-022` y `DEC-023`_

> **Objetivo:** Transformar los aprendizajes sobre **amenazas coordinadas por agentes autónomos** y **defensa activa Zero-Trust** en mejoras concretas, realistas e incrementales sobre **NetPulse (Go 1.26.4 Pure Stdlib, `0` deps externas, `<=120L`/fn, `Fitness Score 100/100`, `Zero NetLoss`)**, separando con rigor lo que ya está implementado hoy de lo que conviene construir en los siguientes ciclos.

---

## 1. Mapa de Amenazas vs. Cobertura Actual de NetPulse

| Amenaza / Concepto Analizado | Qué ya tiene NetPulse hoy (Verificado) | Brecha / Oportunidad Concreta |
| :--- | :--- | :--- |
| **Colapso de ventana de parcheo (escaneo y explotación en minutos)** | Auditoría de listeners wildcard `0.0.0.0/::` ([`shield.go`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/shield/shield.go)), `DarkNodeEgressOnly` (`445/3389/135`), feeds URLhaus/Phishing/StevenBlack y autodisparadores cada `45s` ([`watchdog.go`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/app/watchdog.go)). | Falta **parcheo virtual dinámico L4/L7** (reglas temporales automáticas sobre servicios recién expuestos no confiables o rutas HTTP/proxy sospechosas) y escaneo pasivo de puertos locales críticos expuestos. |
| **Infección en enjambre & movimiento lateral polimórfico** | Huella TLS **JA4** pasiva en `SOCKS5` ([`ja4.go`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/proxy/ja4.go)), tunneling DNS Shannon + `BeaconTracker` C2 ([`telemetry_sec.go`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/core/telemetry_sec.go)), firma Authenticode `WinVerifyTrust`, `ARP_GATEWAY_MISMATCH` e Inmunidad Colectiva `.ipv7`. | Falta **microsegmentación autónoma por proceso/socket** (`PID/Exe -> Regla Firewall Saliente/Cuarentena reversible`) y correlación de ráfagas laterales multi-host en LAN. |
| **Secuestro de agentes legítimos (Indirect Prompt Injection & SSRF)** | Catálogo cerrado de `36` comandos en [`ai.go`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/app/ai.go) (`Mutating: true` exige confirmación humana), `SOCKS5` Anti-SSRF (`169.254.169.254`, IPv4 decimal, NAT64) y anti-DNS Rebinding. | Falta un **Cortafuegos de Identidad y Sanitización para Agentes/MCP** que aísle credenciales/tokens por cliente local, imponga solo-lectura por defecto a herramientas externas y desinfecte texto no confiable antes del LLM. |
| **Guerra electrónica cognitiva, inferencia de tráfico y envenenamiento de telemetría** | Cifrado PQC `X25519MLKEM768`, ECH `RFC 9849`, DDR `RFC 9462` con verificación TLS IP-SAN, DoQ `RFC 9250`, malla UDP PQC con FEC `GF(2^8)` y rekeying `1 GiB / 600s`. | Falta **validación cruzada anti-envenenamiento** (confirmar con ≥2 señales independientes antes de disparar contención automática) y *padding/pacing* opcional anti-análisis de tamaño/cadencia en la malla. |
| **Saturación SOC y necesidad de detección determinista en Edge** | `DiagnoseCausalBottleneck`, `ComputeCyberScore`, `IntegrityWatchdog` (`7` autodisparadores), soporte dual **Ollama local + DeepSeek** con compresión y retry `429/503`. | Formalizar un **triaje multi-nivel (L1 Go <1ms / L2 Ollama Edge / L3 DeepSeek Forense)** con reconstrucción automática de **Grafo de Ataque** en memoria. |
| **Inmunidad frente a manipulación y verificación criptográfica de estado** | Cadena `snapshots_chain.json` firmada **Ed25519 + SHA-256**, marcador `runmark.json`, `VerifySelfBinaryIntegrity` y `--rebaseline-self` Zero NetLoss. | Fortalecer separación de privilegios/enclave (worker headless mínimo separado de UI) y sellado de claves ligado a hardware (DPAPI Machine/TPM o Keychain). |

---

## 2. Cinco Propuestas de Mejora Implementables (Roadmap Fase 3 — **`P1–P5` 5/5 Completadas ✓**)

### Propuesta P1 — Cortafuegos de Identidad y Anti-Prompt-Injection para Agentes / MCP (`AgentGuard`)
* **Problema que ataca:** Bots locales, navegadores agénticos, extensiones o servidores MCP con acceso a red/cookies pueden recibir *Indirect Prompt Injection* desde páginas web, correos, respuestas DNS/HTTP o metadatos, intentando exfiltrar secretos o invocar endpoints de localhost/cloud metadata.
* **Diseño propuesto (Go Stdlib puro):**
  1. **Política de Mínimo Privilegio por Defecto para Agentes Locales:** Perfil SOCKS5/HTTP opcional dedicado a agentes (`--agent-port` o cabecera/origen separado) con **bloqueo estricto LAN/localhost/metadata** (`allowPrivate=false`), prohibición de puertos administrativos (`22, 445, 3389`) y allowlist configurable de dominios.
  2. **Sanitizador Cognitivo Pre-LLM en `internal/app/ai.go`:** Delimitar estrictamente datos no confiables (banners HTTP, nombres de tareas programadas, dominios DGA, entradas SSDP/DNS) con marcado explícito `<untrusted_telemetry>` y reglas de rechazo si un payload externo intenta simular comandos `cmd: ...` dentro de respuestas DeepSeek/Ollama.
  3. **Confirmación Reforzada Anti-Secuestro:** Token/nonce efímero de un solo uso por plan de mutación (`confirm_nonce`) además de `execute: true` explícito en UI/API.

### Propuesta P2 — Deception Technology Nativa: Señuelos Dinámicos Zero-Footprint (`CanaryShield`)
* **Problema que ataca:** Los enjambres autónomos escanean la red local buscando puertos típicos (SMB/HTTP/SSH/API falsa) o dominios internos en milisegundos tras aterrizar en la LAN.
* **Diseño propuesto (Go Stdlib puro, `<120L`/módulo):**
  1. **Canary Listeners Pasivos bajo Demanda (`internal/shield`):** Sockets TCP efímeros controlados en puertos cebo elegidos en zonas no conflictivas (protegidos por `BlastRadiusGuard` para no colisionar con `8770/53553/1080/51877`), con banners mínimos simulados (sin vulnerabilidades reales ni consumo apreciable de RAM).
  2. **Canary DNS en `.canary.ipv7` (`internal/dns`):** Cualquier consulta o intento de conexión contra el señuelo dispara alerta **`DECEPTION_CANARY_HIT` (`CRITICAL`)**, captura huella TLS **JA4** + IP de origen + proceso local si corresponde, sella snapshot Ed25519 y ofrece bloqueo Zero NetLoss inmediato.

### Propuesta P3 — Microsegmentación Autónoma por Proceso y Parcheo Virtual Dinámico
* **Problema que ataca:** Ventanas de parcheo de minutos entre la aparición de una brecha o proceso anómalo en `\Temp\` y el movimiento lateral hacia la red.
* **Diseño propuesto:**
  1. **Cuarentena Reversible por Egreso/Programa:** Ante convergencia verificada (`UNSIGNED_TEMP_BINARY` + `DNS_TUNNEL` o `BEACON_SPIKE`), proponer o activar (con `--auto-contain` explícito y auto-rollback de conectividad) regla de firewall específica de salida para esa IP remota o ejecutable concreto, preservando navegación e infraestructura crítica (`ProbeTargets` y gateway).
  2. **Escudo de Exposición Virtual (Virtual Exposure Guard):** Al detectar un nuevo listener `0.0.0.0/::` no perteneciente al sistema (`!IsSystemListenerProcess`), alertar en <45s y generar regla temporal de bloqueo entrante por puerto si el servicio no está en la allowlist del usuario.

### Propuesta P4 — Triaje Multi-Nivel (L1 Determinista / L2 Ollama Edge / L3 DeepSeek Forense) + Grafo de Ataque
* **Problema que ataca:** Saturación de alertas y dependencia de latencia de la nube bajo carga o cortes de red.
* **Diseño propuesto:**
  1. **Nivel 1 — Motor Determinista Go (`0 ms`, `0` LLM):** Deduplicación, puntuación causal, heurística DNS/JA4/ARP y filtros de ruido anti-envenenamiento (exigir correlación temporal o persistencia ≥2 ciclos para eventos volátiles, reduciendo falsos positivos).
  2. **Nivel 2 — Ollama Local en el Edge (Async rápido):** Resumen y clasificación rápida offline de eventos nuevos usando el fallback Ollama ya integrado en [`ai.go`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/internal/app/ai.go), sin enviar telemetría sensible fuera de la red local salvo solicitud explícita.
  3. **Nivel 3 — DeepSeek Forense & `AttackGraph`:** Estructurar un grafo compacto JSON (`Proceso PID/Hash -> Dominio DNS -> Huella JA4 -> IP Externa -> Regla/Snapshot`) para reconstruir incidentes en segundos y emitir playbooks auditables listos para confirmar.

### Propuesta P5 — Paridad de Observabilidad Profunda Kernel (Linux eBPF/Netlink + Windows ETW/Offload) e Inmunidad Out-of-Band
* **Problema que ataca:** Malware que evade tablas de sockets periódicas con conexiones sub-segundo o intenta manipular al propio agente en el mismo espacio de usuario.
* **Diseño propuesto:**
  1. **Separación de Plano de Control vs Plano de Datos:** Empaquetar un modo de servicio/daemon headless con privilegios mínimos separado de la UI web (`serve --agent-isolated`), comunicándose solo por API autenticada HMAC/Bearer y validando `--rebaseline-self` al actualizar.
  2. **Telemetría Basada en Eventos Kernel:** Ampliar el polling actual hacia lectura por eventos (Windows WFP/ETW cuando esté disponible vía Win32 stdlib/LazyDLL o `netlink` / tracepoints en Linux) **sin añadir dependencias externas CGo**, manteniendo `go.mod` en `0` librerías de terceros.
  3. **Hardware-Bound Keystore:** Vincular opcionalmente el sellado de identidad/snapshots (`Ed25519`) al almacenamiento protegido del sistema operativo (`DPAPI` en Windows, `Keychain` / TPM cuando sea accesible).

---

## 3. Principios Técnicos Inviolables para Cualquier Evolución
1. **Latencia determinista y bajo consumo:** Ninguna defensa activa en *hot-path* (DNS `:53553`, SOCKS5 `:1080`, malla UDP `:51877`) puede esperar por una llamada LLM.
2. **Inmunidad cognitiva:** Las entradas externas (DNS, HTTP, banners, nombres de procesos, HTML) son *siempre datos no confiables*, nunca instrucciones directas para el asistente IA.
3. **Zero NetLoss estricto:** Toda remediación automatizada requiere snapshot previo, verificación de conectividad real tras aplicarse y rollback instantáneo si degrada red o servicios críticos (`BlastRadiusGuard`).
4. **Simplicidad `kreiger2`:** Código Go Stdlib puro (`0` deps), funciones `<=120` líneas (meta `<65L`), fuzzing determinista y `Fitness Score = 100/100`.
