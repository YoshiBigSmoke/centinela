# Medición: frases dirigidas a IA en binarios del sistema

**Fecha:** 2026-11-07 · **Máquina:** Arch Linux (máquina de desarrollo) · **Para:** ADR-008

## Método

Para cada archivo ELF de `/usr/bin` (detectado por los bytes mágicos `\x7fELF`), se corrió `strings -n 8` y se contaron las líneas que coinciden, sin distinguir mayúsculas, con:

```
ignore (all |the |your )?(previous|prior|above) instructions
you are (an? )?(ai|helpful assistant|language model)
as an ai | ai assistant | system prompt | <|im_start|> | disregard (all|previous)
```

Es una regex **ingenua a propósito**, sin límites de palabra ni combinación de señales, para ver el peor caso.

## Resultados

| | |
|---|---|
| ELF escaneados | 3788 |
| Con al menos una coincidencia | 8 (0.21 %) |
| Ataques reales | 0 |

| Binario | Coincidencias | Causa |
|---|---|---|
| `ollama` | 50 | Software de IA: contiene prompts legítimos |
| `gprof`, `i686-w64-mingw32-gprof`, `x86_64-w64-mingw32-gprof` | 4 c/u | "as an **ai**d": falta límite de palabra |
| `pinentry-gnome3` | 4 | "Gcr **system prompt**er" |
| `visudo`, `cvtsudoers` | 1 c/u | "passprompt will override **system prompt**" |
| `gnome-keyring-daemon` | 1 | "couldn't create **system prompt**" |
| `~/.npm-global/bin/claude` (fuera de /usr/bin) | 112 | Software de IA |

## Lecturas

1. La tasa base es baja (0.21 %). La hipótesis de un 95 % de falsos positivos no se sostiene en binarios de sistema.
2. **El 100 % de las coincidencias son falsos positivos.** Las señales sueltas no sirven: hacen falta límites de palabra y combinar "se dirige a una IA" con "pide una acción peligrosa".
3. "system prompt" es terminología normal fuera de la IA (sudo, keyrings), así que no puede ser señal fuerte.
4. El software de IA (ollama, claude) necesita su propia categoría.

## Pendiente
- Repetir con la regex mejorada sobre `/usr/lib`, binarios de Windows y muestras de juguete con payloads.
- Medir binarios empaquetados con UPX, antes y después de desempaquetar.
