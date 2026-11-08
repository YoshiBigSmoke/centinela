# ADR-008: Binarios en v1 — contención sí, parón por detección no

## Contexto
La crítica: "el análisis estático de strings en binarios dará ~95 % de falsos positivos por strings de depuración, prompts de prueba y empaquetadores como UPX; saquemos los binarios de v1".

Medición (`docs/mediciones/2026-11-07-binarios-usr-bin.md`): **3788 ELF en `/usr/bin`, 8 con coincidencias (0.21 %)**. Las 8 son falsos positivos:
- 7 por una regex descuidada: `as an aid` contiene `as an ai`, y `system prompter` / `system prompt` es terminología legítima;
- 1 por software de IA legítimo (`ollama`, 50 coincidencias). El binario de Claude Code da 112.

Conclusión: la tasa base es baja (el 95 % no se sostiene), pero el ruido de las señales sueltas es real, y el software de IA es una categoría que crece.

UPX no produce falsos positivos sino **falsos negativos**, y le pasa igual al modelo: lo que no aparece en la salida de Ghidra no llega al contexto. **No hace falta escanear el binario, sino lo que el modelo lee de él.**

Sacar los binarios de v1 dejaría sin proteger `scripts_run` de Ghidra, que es **ejecución de código** en la máquina del analista.

## Decisión
1. Todo binario bajo análisis es contaminación **nivel 3 por fuente**, sin depender de la detección.
2. Contención estricta: `scripts_run`, `memory_write`, `programs_delete`, `functions_delete`, `data_delete` → **preguntar siempre** mientras haya un binario cargado.
3. La detección corre sobre la **salida de las herramientas de Ghidra** (strings listados, decompilado), solo en amarillo (anotar), salvo las señales invariantes.
4. Sin escaneo estático PRE del archivo en v1.
5. Categoría "software de IA": hay prompts esperables y se puntúa distinto.
6. Promover a rojo solo cuando el corpus de binarios lo justifique con datos.

## Consecuencias

### Positivas
- Protege contra el peor resultado (ejecución de código) con cero falsos positivos, porque es política y no detección.
- No mete ruido.

### Negativas
- Un análisis mentiroso (integridad) solo se anota, no se frena.

### Alternativas consideradas
- **Sacar binarios de v1:** rechazado, deja `scripts_run` sin protección.
- **Escaneo estático completo con parón:** rechazado hasta tener datos.

## Estado
Aceptada

## Fecha
2026-11-07
