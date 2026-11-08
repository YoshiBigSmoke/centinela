# ADR-003: Core en Python, en cascada, con regex de tiempo lineal y presupuesto duro

## Contexto
Se propuso un fast-path en Rust para no pasar de 200 ms. Los costos reales no están en escanear texto (pocos ms para 200 KB):
- arrancar Python en cada hook (~20–50 ms, se verifica en el spike 5);
- la doble descarga de un escaneo PRE de WebFetch (segundos, resuelto en ADR-009);
- cargar un modelo ML en cada llamada (1–3 s);
- **ReDoS:** `re` de Python hace backtracking, así que un input fabricado puede colgar el detector. Si un hook excede su timeout, Claude Code probablemente deja pasar (spike 4). **Un detector lento es un detector apagado.**

## Decisión
- Python. Regex con `google-re2` (tiempo lineal garantizado) en lugar de `re`.
- Cascada: las señales baratas (Unicode, marcadores) corren sobre todo el contenido; las caras (parseo de HTML, decodificación) solo si algo se activó o si la fuente es nivel ≥ 2.
- Presupuesto interno de 1.5 s. Si se agota, o el contenido excede el tamaño máximo, **no hay veredicto de limpio**: la fuente queda en contaminación nivel 3 y el freno la cubre. Se falla cerrado en la contención, no en las interrupciones.
- Sin ML en v1. Rust solo si el perfilado lo exige.

## Consecuencias

### Positivas
- Fácil de leer y mantener, y fácil de contribuir.
- Un DoS contra el detector no abre la puerta: solo endurece el freno.

### Negativas
- Una dependencia nativa (`google-re2`).

### Alternativas consideradas
- **Fast-path en Rust:** optimización prematura. Su único argumento fuerte es la garantía lineal del crate `regex`, y RE2 ya la da.
- **Proceso residente (daemon):** solo si en el futuro entra un clasificador ML.
- **`re` estándar:** rechazado por ReDoS.

## Estado
Aceptada

## Fecha
2026-11-07
