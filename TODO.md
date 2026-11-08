# TODO

Pendientes registrados para no perderlos (rol de líder: lo que no es crítico se anota y se sigue).

## Huecos verificados (conformidad 2026-11-07, Claude Code 2.1.281)
- [ ] **Bash con salida ≠0** dispara `PostToolUseFailure`, que no permite reemplazar: el original llega al modelo. Centinela hace parón y pide `/rewind`. Buscar mitigación (p. ej. PreToolUse que envuelva comandos de lectura para que no fallen).
- [ ] **Salida grande**: el original viajó a `/v1/messages/count_tokens` (no a `/v1/messages`). Precisar qué herramienta lo envía (¿el chequeo de tamaño de Read?) y si ocurre antes del hook.

## Por probar
- [ ] Formas de WebFetch y WebSearch (están en el matcher, pero su reemplazo no está verificado).
- [ ] MCP: imagen, `structuredContent`, `isError`.
- [ ] Bash con la forma documentada de 4 campos (sin `noOutputExpected`).
- [ ] Carreras: timeout, `Esc` durante el hook, hooks concurrentes (repetir N veces).
- [ ] Una corrida interactiva en auto mode (todo lo anterior fue con `-p`).
- [ ] Precedencia si otro hook también devuelve `updatedToolOutput`.
- [ ] Managed settings y `ConfigChange` contra `disableAllHooks` en un proyecto.

## Mejoras
- [ ] Migrar regex a `google-re2` (ADR-003).
- [ ] Fail-closed ante error interno (hoy deja pasar con aviso visible).
- [ ] Excepciones con caducidad por origen (ADR-004).
- [ ] Plegado de homoglifos (ADR-005).
- [ ] Medir alertas/hora con las salidas reales de los transcripts.
- [ ] Actualizar ADRs: 006, 007 y 009 retirados del v1; nuevos 010 (cuarentena), 011 (perfil nativo), 012 (instalación).
