# Directivas del Agente del Workspace (`AGENTS.md` - NetPulse Autonomous Agent)

- **Norte & Principios (`DEC-021`):** NetPulse (`Go 1.26.4` Pure Stdlib + `kreiger2`) rige este workspace manteniendo **0 dependencias externas en `go.mod`**, funciones `<=120` líneas, invariante **Zero NetLoss**, verificación rápida (`scripts/verify_netpulse.py`) y **Fitness Score `100/100`** (`scripts/fitness_audit.py --target go`). Documentación guía en [`docs/AUTONOMOUS_OPERATIONAL_MANIFESTO.md`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/docs/AUTONOMOUS_OPERATIONAL_MANIFESTO.md) y [`docs/NUEVO_NORTE_FUNCIONAL.md`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/docs/NUEVO_NORTE_FUNCIONAL.md).
- **Directiva Inicial:** Antes de editar código, leer `.continuity/{PROJECT,STATE,TASK,DECISIONS}.md` y verificar salud base (`python scripts/verify_netpulse.py`).

## 1. Comunicación Breve y Concisa (Obligatorio)
- **Toda respuesta al usuario debe ser breve, directa y al grano** (máximo 3-5 viñetas o líneas cortas).
- Reporta únicamente métricas verificadas, acciones ejecutadas, enlaces clicables `file:///` y estado de temporizadores.

## 2. Arquitectura Multinivel de Ciclos y Sub-Ciclos (`NetPulse`)
- **A. Ciclos del Agente IA:**
  1. **Periódicos (`schedule`):**
     - **Ciclo Macro de Entrega de Valor (`DurationSeconds=2400`, 40m):** Rotación entre `cmd/netpulse/`, `internal/{core,probe,shield,dns,proxy,mesh,app}/`, `scripts/` y `.continuity/` con **Regla Anti-Relleno y Diseño Ameno**: cada ciclo DEBE entregar al menos 1 mejora concreta (código/UX/seguridad/rendimiento/diseño Matrix) + su test de regresión, junto con sonda empírica in situ, `fitness_audit.py --target go` y `git diff --check`.
     - **Descanso Obligatorio por Ítem (`DEC-018` / `DEC-019`):** Pausa obligatoria mediante `schedule` antes de iniciar el siguiente ítem en planes autónomos multi-ítem (`DurationSeconds=2400` según directiva global vigente; referencia histórica `1200` en `DEC-019`).
     - **Sub-Ciclo de Vigilancia Antigravity (cada 3er ciclo o diario):** Evaluar nuevas skills/workflows (`antigravity-guide`, `agy-customizations`, `run_workflow`, `swarm`, `schedule`).
  2. **Por Necesidad (Reactivos):** Contención inmediata ante fallo en `go test -short -count=1 ./...` (**suite rápida y determinista**, la que corre `scripts/verify_netpulse.py`), caída del demonio local o degradación física de red (`bufferbloat_grade >= C`, pérdida > 0%, anomalía ARP); auditoría de seguridad en endpoints HTTP, DNS Guard, SOCKS5 Anti-SSRF, PQC/DPAPI o mutaciones `execute: true`. Los tests marcados con `testing.Short()` omiten escaneos reales del host (WMI/AV, persistencia, sockets/ARP, ping/DoH/bufferbloat) y se ejecutan en la suite completa `go test -count=1 ./...` (hitos / poda `3+1`).
  3. **Ocasionales (Hitos / Poda `3+1`):** `go test -v -count=1 ./...`, `GOOS=linux go build ./...`, poda de código duplicado o muerto (`<=120L`/fn) y armonización documental.
  4. **Por Voluntad (Innovación RFC & Kernel):** Investigación web continua (L4S/ECN/TCP BBRv3/Prague, DoH3/DoQ `RFC 9250`, ECH, `X25519MLKEM768`, Wi-Fi 7 MLO / Wi-Fi 8 UHR, QoS Gaming/Windows `NonBestEffortLimit`, Zero-Trust ARP Radar, Windows 11/Linux NetStack).
- **B. Ejecución Autónoma del Software (`NetPulse`):**
  - El binario [`dist/NetPulse.exe`](file:///c:/Users/Frondabrick/Desktop/dvd/Optimizador%20de%20redes/dist/NetPulse.exe) opera continuamente en local (`tray` / `serve`) sin depender del agente LLM: sonda causal bajo demanda o SSE en vivo, DNS Guard DoH/Strict-DoT, Proxy SOCKS5 + PAC, escudo Win32 sockets/ARP y malla PQC opcional.

## 3. Verificación Empírica Real In Situ & Zero NetLoss (Obligatorio)
- **Zero NetLoss:** Ninguna mutación del SO (`optimize`, `system-dns`, `pac`, `audit --block-ip`, `tunnel --execute`, `autostart`) sin flag explícito `--execute` / `execute: true`, snapshot previo y rollback automático si falla conectividad.
- **Pruebas Reales In Situ:** Ejecutar `.\dist\NetPulse.exe diagnose` (o `POST /api/probe/run` contra demonio vivo) y `.\dist\NetPulse.exe audit` sobre hardware real para verificar latencia, bufferbloat, DoQ/QUIC, Path MTU, Wi-Fi RSSI, sockets Win32 y ARP LAN.

## 4. Protocolo de Continuidad Externa (`.continuity/`)
- Fuente de verdad: repositorio + `verify_netpulse.py` + `fitness_audit.py --target go` + `.continuity/{PROJECT,STATE,DECISIONS,TASK,HISTORY}.md`.
- **Higiene de Contexto (`DEC-017`):** Recomendar `/compact` cuando crezca la conversación y mantener `.continuity/{STATE,DECISIONS,TASK}.md` compactos y autocontenidos para habilitar rotación limpia a hilo nuevo al cerrar hitos.

<!-- pendientes:inicio (regla G:\AGENTS.md §7 · AGE-009) -->
- **Las preguntas al usuario no bloquean** (`G:\AGENTS.md` §7): se anotan en `.continuity\PENDIENTES.md` con al menos dos alternativas `(a)`, `(b)`, `(c)`, una **recomendada** (que es el supuesto vigente que ya se está ejecutando), la fecha **`Vence`** (7 días por defecto · 14 si toca dinero, contrato o algo irreversible · nunca después de una fecha crítica menos 7 días) y el supuesto vigente; el ciclo sigue con el siguiente objetivo permitido. Al vencer sin respuesta se aplica sola la recomendada con `python -X utf8 G:\Agente\tools\revisarPendientes.py --bandeja .continuity\PENDIENTES.md` y se registra el `DEC-00N`. El informe de cierre lista cada `PRE-00N` con su recomendada, supuesto y `Vence`.
<!-- pendientes:fin -->
