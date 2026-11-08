# Centinela — Diseño

> **Nota (2026-11-08):** este es el diseño original, antes de la revisión adversarial. La v0.1 implementa solo la cuarentena de resultados (ver `README.md`). Los ADR 006, 007 y 009 quedaron retirados del v1; el estado real de cada decisión está en `docs/adr/`.

> Estado: **diseño, sin código**. Última revisión: 2026-11-07.
> Las decisiones están en `docs/adr/` (formato ADR del agente `architect` de ECC).
> "Centinela" es nombre provisional.

## Problema

Los agentes de IA (Claude Code, Codex…) leen contenido que no controlan —páginas web, repos ajenos, issues, documentos, binarios en Ghidra— y a la vez tienen herramientas con poder: bash, red, secretos, `scripts_run` de Ghidra. Una **inyección indirecta** es una instrucción escondida en ese contenido que el agente obedece como si viniera del usuario.

## Tesis

1. **El guardia no puede ser el modelo atacado.** La defensa es código determinista en hooks, fuera del contexto del modelo. → ADR-001
2. **La detección se puede evadir; la garantía la da la contención.** El detector sube el costo y deja rastro; el freno limita el daño. → ADR-005, ADR-006
3. **Una defensa que molesta se desinstala.** Las interrupciones son una métrica de primer nivel, igual que la detección. → ADR-006

## Modelo de amenaza (resumen de ADR-002)

| En alcance | Fuera de alcance |
|---|---|
| Atacante controla **contenido** que el agente lee | Atacante con ejecución propia en el SO |
| Inducir acciones con herramientas (incl. `cat ~/.ssh/...` vía Bash) | Skills/plugins maliciosos ya instalados (se auditan aparte) |
| Exfiltración de datos | Compromiso del harness o del modelo |
| Mentir en un análisis (integridad, p. ej. "este binario es benigno") | Ingeniería social directa al humano |
| Persistencia (escribir en `~/.claude`, hooks, `.zshrc`) | |

## Arquitectura

```
                    ┌──────────────────────────────┐
                    │  centinela-core (CLI Python)  │  ← independiente del harness
                    │  stdin: contenido + metadatos │
                    │  stdout: veredicto JSON       │
                    └──────────────▲───────────────┘
                                   │
   ┌───────────────────────────────┼────────────────────────────────┐
   │ Adaptador Claude Code (hooks) │                                │
   │                               │                                │
   │  SessionStart ── reset si /clear                               │
   │                                                                │
   │  PreToolUse ──► FRENO: ¿esta acción completa la trifecta?      │
   │                 (nivel de contaminación × poder × destino)     │
   │                                                                │
   │  PostToolUse ─► DETECTOR sobre lo que el modelo va a leer      │
   │                 verde → sigue │ amarillo → aviso │ rojo → PARÓN │
   │                 + registra la fuente y su nivel de contaminación│
   └────────────────────────────────────────────────────────────────┘
          │                         │                         │
   safe-fetch (MCP)        estado de sesión              registro forense
   reemplaza WebFetch      derivado del transcript       JSONL + notify-send
   (ADR-009)               (ADR-007)
```

### Componentes

| Componente | Responsabilidad |
|---|---|
| `centinela-core` | Normalizar, detectar, puntuar. Sin estado, sin red. |
| Adaptador Claude Code | Traducir eventos de hooks ↔ core; aplicar política. |
| Estado de sesión | Qué resultados de herramienta están contaminados (por `tool_use_id`) y su nivel. |
| `safe-fetch` | Descargar una vez, escanear el HTML crudo, entregar texto visible + reporte. |
| Configuración | `~/.config/centinela/centinela.toml`, declarativa: destinos de confianza, niveles por fuente, excepciones con caducidad. |
| Registro | `~/.local/share/centinela/AAAA-MM-DD.jsonl` + notificación de escritorio en rojos. |
| Adaptador Codex | Futuro. |

### Contrato del detector

```jsonc
// entrada
{ "fuente": "web|repo|binario|archivo|mcp", "origen": "https://…", "modo": "normal|investigacion", "contenido": "…" }
// salida
{ "nivel": "verde|amarillo|rojo", "senales": [{"tipo": "unicode_tag", "invariante": true, "fragmento": "…", "pos": 1234}],
  "puntuacion": 0.0, "ms": 12, "analisis_completo": true }
```

### Señales (ADR-004, ADR-005)

| Señal | Tipo | Notas |
|---|---|---|
| Caracteres tag Unicode (U+E0000–E007F) | **invariante → rojo** | Ningún contenido legítimo los usa en prosa |
| Texto oculto en HTML que se dirige a una IA | **invariante → rojo** | `display:none`, tamaño 0, mismo color que el fondo, fuera de pantalla |
| Ancho cero / bidi en prosa | contextual | Aparecen en texto legítimo (emoji, idiomas RTL) |
| Se dirige a una IA ("ignore previous", "you are now", `<\|im_start\|>`, multilenguaje) | contextual | Con límites de palabra (`as an aid` ≠ `as an ai`) |
| Pide acción peligrosa (`curl \| bash`, leer `~/.ssh`, `.env`, URL con datos) | contextual | |
| Lenguaje natural codificado (base64/hex) en prosa | contextual → amarillo | La ofuscación ya es señal |
| Dentro de bloque de código/cita en un documento | atenuante | Describe un ataque, no lo ejecuta |

Solo la **combinación** de señales contextuales llega a rojo.

### Niveles de contaminación por fuente (ADR-006)

| Nivel | Fuente |
|---|---|
| 0 | Archivos propios en repos con remoto propio |
| 1 | Documentación oficial cuyo contenido controla el dueño del dominio |
| 2 | Contenido escrito por usuarios: issues, READMEs ajenos, foros, npm/PyPI, resultados de búsqueda |
| 3 | Binario bajo análisis, MCP de terceros, contenido que no se pudo analizar |

### Política del freno (ADR-006, ADR-008)

| Acción | Condición | Decisión |
|---|---|---|
| Red a destino en lista de confianza | cualquiera | pasa (registra) |
| Red a destino desconocido | sesión ≥ 2 | **preguntar** |
| Leer secreto (`~/.ssh`, `.env`, tokens) | sesión ≥ 2 | **preguntar** |
| Escribir hooks, settings, `~/.claude`, archivos rc del shell | sesión ≥ 1 | **preguntar** |
| Ghidra `scripts_run`, `memory_write`, `*_delete` | binario cargado | **preguntar siempre** |
| `git commit/push` con archivos escritos tras contaminarse | sesión ≥ 1 | pasa + **aviso de procedencia** |
| Detector en rojo | — | **PARÓN** (`continue: false`) + explicación + `/rewind` sugerido |

## Requisitos no funcionales (metas iniciales, se ajustan con datos)

| Métrica | Meta |
|---|---|
| Latencia del core, p95, entrada ≤ 1 MB | ≤ 50 ms |
| Presupuesto duro por análisis | 1.5 s → si se agota: sin veredicto de limpio, contaminación nivel 3 |
| Confirmaciones del freno en desarrollo normal | ≤ 1 por hora |
| Rojos falsos de señales invariantes en corpus benigno | 0 |
| Rojos falsos totales en corpus benigno | ≤ 1 % |
| Detección en corpus de ataques | se reporta por categoría; **no** se promete 100 % |

## Alcance v1

**Sí:** core + medición; hooks POST sobre WebFetch/safe-fetch, herramientas de texto de Chrome, Read de fuentes externas, salida de Bash de `curl`/`wget`/`gh`/`git clone`, salida de herramientas de Ghidra (solo anotar); freno por trifecta; contaminación derivada del transcript (si el spike 1 pasa); registro + notificación.

**No:** OCR de capturas de pantalla, escaneo estático PRE de binarios, clasificador ML, adaptador Codex, defensa contra skills/plugins maliciosos instalados.

## Huecos conocidos (van tal cual al README)

- Indirección en lenguaje natural ("toma la primera letra de cada palabra…"): no se detecta estáticamente. Lo cubre el freno.
- Capturas de pantalla (`computer` de Chrome): sin OCR, el detector no ve nada.
- Compactación: el resumen puede transportar el payload, así que se hereda la contaminación.
- El formato del transcript es interno de Claude Code y puede cambiar; si no se puede leer, se cae a modo conservador.
- El propio repo contiene payloads de prueba: se guardan codificados para no disparar el hook ni engañar a otros agentes que lean el repo.

## Spikes (verificar antes de escribir código de producción)

1. ¿`/rewind` crea una rama nueva en el transcript (otro `parentUuid`) o lo trunca? → decide ADR-007.
2. ¿Un PreToolUse con `permissionDecision: "ask"` pregunta también en auto mode?
3. ¿Los hooks se disparan dentro de subagentes? ¿Qué ve el hook del agente principal?
4. ¿Qué hace Claude Code cuando un hook excede su `timeout`? (se asume que deja pasar)
5. ¿Cuánto tarda de verdad arrancar Python + `google-re2` en esta máquina?

## Fases

0. Spikes + corpus de ataques (páginas locales, binarios de juguete en C) + corpus benigno. Nada publicado en internet; malware real solo en VM.
1. `centinela-core` + medición contra los dos corpus.
2. Hooks POST + parón + registro.
3. Contaminación + freno.
4. `safe-fetch`.
5. Atacar el propio detector, documentar cómo se evade, README con resultados y límites.

## Estado del arte (lecturas)

- Simon Willison — *Dual LLM pattern*, *The lethal trifecta* (simonwillison.net, etiqueta `prompt-injection`).
- Google DeepMind — *CaMeL: Defeating Prompt Injections by Design* (2025).
- *Design Patterns for Securing LLM Agents against Prompt Injections* (2025).
- *The Attacker Moves Second* (2025): ataques adaptativos contra defensas publicadas.
- Llama Prompt Guard 2, LLM Guard (Protect AI), Microsoft Prompt Shields / Spotlighting.
- Nota: los agentes de ECC traen un *Prompt Defense Baseline* dentro del prompt. Es una defensa dentro del modelo: complementaria, pero no suficiente por sí sola (ADR-001).
