# ADR-009: safe-fetch reemplaza a WebFetch

## Contexto
WebFetch le pasa la página a un modelo pequeño y entrega un **resumen**: un hook POST nunca ve el HTML crudo, donde vive el texto oculto. Un escaneo PRE que descargue la página por su cuenta implica **doble descarga** (segundos de latencia) y cloaking: el servidor puede servirle una versión distinta al hook que a WebFetch.

## Decisión
Un MCP propio, `safe-fetch`, que descarga **una sola vez**, escanea el HTML crudo (texto oculto incluido) y entrega el texto visible con el reporte del detector. Cuando centinela está instalado, WebFetch se niega por permisos (configurable). Va en la fase 4.

## Consecuencias

### Positivas
- Una sola descarga.
- El modelo lee exactamente la versión que se escaneó.
- El escaneo ve el HTML completo.

### Negativas
- Hay que mantener un MCP.
- Se pierde el resumen de WebFetch, así que el modelo lee más tokens. Mitigación: extraer el contenido principal y truncar.

### Alternativas consideradas
- **Hook PRE con doble descarga:** latencia y cloaking.
- **Solo POST sobre el resumen:** ciego al HTML.

## Estado
Retirada del v1 (2026-11-07): WebFetch ya trae protecciones; un fetch propio sería otro canal de salida. Ver la revisión en `README.md` y `TODO.md`.

## Fecha
2026-11-07
