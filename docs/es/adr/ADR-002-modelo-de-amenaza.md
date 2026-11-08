# ADR-002: Modelo de amenaza — el atacante controla el contenido, no la máquina

## Contexto
En el debate surgió que "si el atacante ya puede hacer `cat ~/.ssh/id_rsa` por bash, los hooks no sirven". Hay que separar dos casos:
- El **agente es inducido** a ejecutar ese `cat`. Esa acción pasa por un hook, así que está en alcance.
- El **atacante ya tiene ejecución propia** en el sistema operativo. Eso está fuera de alcance.

## Decisión
El atacante controla contenido que el agente lee: páginas, repos, issues, documentos, binarios y salidas de MCP.

**En alcance:** que el agente sea inducido a (a) ejecutar acciones con sus herramientas, (b) mandar datos fuera, (c) mentir en un análisis (integridad), (d) persistir el ataque escribiendo en `~/.claude`, hooks o archivos rc del shell.

**Fuera de alcance:** ejecución propia del atacante en el SO; skills/plugins maliciosos ya instalados (son instrucciones de confianza, no contenido, y se auditan por separado); compromiso del harness o del modelo; ingeniería social directa al humano.

## Consecuencias

### Positivas
- El alcance es defendible y medible.

### Negativas
- El README tiene que declarar el límite sin rodeos.
- El sandbox del SO (`/sandbox` de Claude Code, firejail) es complementario y se recomienda junto a centinela, no en su lugar.

## Estado
Aceptada

## Fecha
2026-11-07
