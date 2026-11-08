# ADR-006: El freno se activa por trifecta y destino, con contaminación por niveles

## Contexto
Si el freno pregunta cada vez que la sesión está contaminada y hay red de por medio, la herramienta se desinstala en una semana (fatiga de alertas). Pero sin freno, la detección es evadible (ADR-005).

## Decisión
- **Contaminación por niveles según la fuente:** 0 propio, 1 documentación oficial, 2 contenido de usuarios, 3 binario/MCP de terceros/no analizable.
- **El freno pregunta solo cuando la acción completa la trifecta:** sesión ≥ 2 + (secreto leído o acción de alto poder) + (destino fuera de la lista o acción irreversible).
- **Lo que importa es el destino, no el comando:** la lista declarativa de destinos de confianza incluye remotos git propios, VPS propios y registros de paquetes. `git push origin` a un remoto propio pasa; `curl` a un dominio desconocido con datos en la URL frena.
- **Persistencia** (escribir hooks, settings, `~/.claude`, archivos rc): pregunta con sesión ≥ 1.
- **Procedencia:** en `git commit/push`, los archivos escritos después de contaminarse la sesión se listan como aviso **no bloqueante**. Cubre el riesgo de integridad (código malicioso que se cuela en un repo propio) sin frenar.
- **Métrica de producto:** ≤ 1 confirmación por hora en desarrollo normal, medida con sesiones grabadas. Si se excede, el diseño falla aunque detecte todo.

## Consecuencias

### Positivas
- La fricción se concentra en las combinaciones que de verdad son peligrosas.

### Negativas
- Hay que mantener la lista de destinos.
- Un remoto propio **público** puede servir de canal de exfiltración. Por eso leer un secreto con sesión ≥ 2 ya pregunta por sí solo.

### Alternativas consideradas
- **Freno con cualquier contaminación:** rechazado por fatiga.
- **Solo detección, sin freno:** rechazado, es evadible.

## Estado
Retirada del v1 (2026-11-07): la contención de Bash se delega al sandbox de Claude Code. Ver la revisión en `README.md` y `TODO.md`.

## Fecha
2026-11-07
