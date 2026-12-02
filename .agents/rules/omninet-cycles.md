---
trigger: always_on
---

# NetPulse Antigravity Workspace Rules (`omninet-cycles`)

- **Arquitectura de Ciclos y Sub-Ciclos (`AGENTS.md §2`):**
  - *Periódicos (Regla Anti-Relleno y Diseño Ameno)*: Ciclo Macro cada 40m (`schedule` `DurationSeconds=2400`) con rotación por `cmd/netpulse/`, `internal/{core,probe,shield,dns,proxy,mesh,app}/`, `scripts/` y `.continuity/`. **Cada ciclo debe entregar al menos 1 mejora concreta de producto/código/seguridad/UX/diseño Matrix + su test de regresión**, verificando `scripts/verify_netpulse.py` y `scripts/fitness_audit.py --target go` (`100/100`).
  - *Por Necesidad*: Contención inmediata ante fallo de `go test -count=1 ./...`, degradación física (`bufferbloat_grade >= C`, pérdida > 0%, anomalía ARP) o fallo de arranque; Auditoría de Seguridad al tocar HTTP/SSE, DNS Guard, SOCKS5 Anti-SSRF, Cripto/DPAPI o mutaciones `execute: true` Zero NetLoss.
  - *Ocasionales*: Suite `go test -v -count=1 ./...`, `GOOS=linux go build ./...`, poda `3+1` (`0` funciones `>120L`), `git diff --check` y armonización `.continuity/`.
  - *Por Voluntad*: Investigación web RFC/Kernel (L4S, DoQ/DoH3, ECH, `X25519MLKEM768`, Wi-Fi 7 MLO, eBPF/NetAdapterCx) e implementación de alto impacto.
- **Invariante Zero NetLoss**: Ninguna mutación del SO sin `--execute` / `execute: true` explícito, snapshot previo y auto-rollback ante pérdida de conectividad.
- **Verificación Empírica Real**: Ejecutar `.\dist\NetPulse.exe diagnose` (o `/api/probe/run`) y `.\dist\NetPulse.exe audit` en cada ciclo, manteniendo respuestas breves (3-5 viñetas).
- **Descanso Obligatorio por Ítem**: Seguir descanso tras verificar al 100% cada ítem antes de iniciar el siguiente (`schedule` conforme a directiva global y `DEC-018`/`DEC-019`).
- **Higiene de Contexto (`DEC-017`)**: Usar frecuentemente `/compact` en conversaciones largas y dejar `.continuity/{STATE,DECISIONS,TASK}.md` compactos y autocontenidos al cerrar hitos.
