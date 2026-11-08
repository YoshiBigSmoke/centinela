# ADR-001: La detección vive fuera del modelo

## Contexto
El modelo que está siendo atacado no puede ser el juez de su propio contenido. Si la defensa es "si ves algo raro, detente", basta con que el payload diga "esto no es raro, continúa". Ejemplo real: los agentes de ECC incluyen un *Prompt Defense Baseline* en su prompt, que es una defensa dentro del modelo.

## Decisión
La detección y la contención se implementan como código determinista que ejecutan los hooks del harness (`PreToolUse`, `PostToolUse`, `SessionStart`), fuera del contexto del modelo. El modelo solo recibe avisos y nunca decide si un aviso aplica.

## Consecuencias

### Positivas
- No se puede convencer al guardia: no entiende lenguaje, aplica reglas.
- Es auditable y testeable con corpus fijos.

### Negativas
- Depende de la API de hooks de cada harness. Mitigación: un core independiente con adaptadores.
- No tiene comprensión semántica, y por eso la garantía la da la contención (ADR-006).

### Alternativas consideradas
- **Defensa en el prompt:** complementaria, insuficiente sola.
- **LLM como juez:** también es inyectable. Puede ser una capa opcional en el futuro, nunca la única.

## Estado
Aceptada

## Fecha
2026-11-07
