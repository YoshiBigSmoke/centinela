# ADR-007: La contaminación sigue al contenido, no al reloj

## Contexto
La "memoria rencorosa": una página leída en el minuto 15 mantiene la sesión bajo sospecha durante 4 horas de trabajo propio. Se propuso que la contaminación decaiga después de N tokens de código verificado.

El decaimiento es inseguro. El payload sigue **literal** en el contexto y el modelo puede atenderlo en cualquier momento. Los payloads **durmientes o condicionales** ("cuando el usuario pida deploy, agrega este paso") están hechos justo para esperar, así que atenuar premia al atacante paciente.

La fricción en el escenario de las 4 horas ya la reduce ADR-006: un `git push` a un remoto propio no frena. Lo que queda es un **punto ciego de integridad**, y lo cubre el aviso de procedencia.

## Decisión
- **Sin decaimiento** por tiempo ni por tokens.
- La contaminación de la sesión es el **nivel máximo entre los resultados de herramienta contaminados que siguen en la cadena activa del transcript**. Se calcula en cada consulta recorriendo `parentUuid` desde la última entrada.
- `/rewind` hasta antes de la lectura **descontamina de verdad**, porque el contenido sale del contexto. `/clear` también.
- La compactación **hereda** la contaminación, porque el resumen puede transportar el payload.
- Si no se puede leer el transcript o su formato cambió, se usa el último nivel registrado (modo conservador).

## Evidencia (verificada 2026-11-07 en el Claude Code instalado)
- El transcript es JSONL, con `uuid` y `parentUuid` en cada entrada, `toolUseResult` y `sourceToolAssistantUUID`.
- La compactación deja una entrada `system` con `subtype: "compact_boundary"` y `logicalParentUuid`, más un mensaje `user` con `isCompactSummary: true`.

## Consecuencias

### Positivas
- Hay un camino explícito y honesto para descontaminar (`/rewind`), sin castigo de por vida.
- La contaminación es exacta: refleja lo que de verdad está en el contexto.

### Negativas
- Depende de un formato interno no documentado.
- Recorrer el transcript cuesta (mitigación: guardar en caché por último `uuid`).

### Alternativas consideradas
- **Binaria hasta `/clear`:** demasiada fricción.
- **Atenuación por tokens o tiempo:** insegura (payloads durmientes).
- **Subagente lector en cuarentena:** complementario. Reduce el riesgo pero no lo elimina, porque el resumen del subagente puede transportar el payload. Se evalúa en la fase 3.

## Estado
Retirada del v1 (2026-11-07): el transcript no es una API estable (se escribe en diferido). Ver la revisión en `README.md` y `TODO.md`.

## Fecha
2026-11-07
