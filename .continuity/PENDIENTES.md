# Preguntas al usuario (`PENDIENTES.md`)

Lo que NetPulse espera del usuario, escrito para que **no bloquee** el trabajo (`G:\AGENTS.md` §7).
Cada pregunta lleva alternativas, una **recomendada** y una fecha **Vence**: si el usuario no responde en ese plazo, el agente aplica solo la recomendada (`python G:\Agente\tools\revisarPendientes.py`). Mientras espera, decide con el supuesto reversible de menor riesgo y la corrida sigue siempre.

## Abiertas

_(sin preguntas abiertas al 2026-12-26)_

| ID | Fecha | Pregunta | Alternativas | Recomendada | Vence | Supuesto vigente | Estado |
|---|---|---|---|---|---|---|---|

## Respondidas

| ID | Fecha | Origen | Alternativa | Qué se hizo |
|---|---|---|---|---|
| — | — | — | — | — |

## Reglas
- `PRE-00N` correlativo; estado `abierta` · `respondida` · `descartada`.
- **Alternativas:** al menos dos, rotuladas `(a)`, `(b)`, `(c)`; una de ellas va como **Recomendada**.
- **Recomendada:** por diseño es la opción reversible de menor riesgo, es decir el **supuesto vigente** que el agente ya está ejecutando; si la pregunta es un límite duro, la recomendada es **no hacer** la acción.
- **Vence:** fecha `YYYY-MM-DD`. Plazo: **7 días** por defecto · **14 días** si toca dinero, contrato o algo irreversible · nunca después de una fecha crítica conocida (se toma 7 días antes). Se permite **una** prórroga con motivo anotado.
- **Al vencer sin respuesta:** `python G:\Agente\tools\revisarPendientes.py --bandeja <ruta>` aplica la recomendada, mueve la fila a «Respondidas» con origen `vencimiento automático` y avisa para registrar `DEC-00N`.
- Si el usuario elige otra alternativa antes de vencer, se aplica la suya y se registra `DEC-00N`.
- Un límite duro (dinero, borrado irreversible, cruzar proyectos) no frena el ciclo: la acción no se hace ni se simula y el ciclo sigue con el siguiente objetivo permitido.
- Este archivo **no reemplaza** `TASK.md` ni `DECISIONS.md`: es la bandeja de lo que espera al usuario.
- Al responder: mover la fila a «Respondidas» con fecha, alternativa y qué se hizo. No se borra.

