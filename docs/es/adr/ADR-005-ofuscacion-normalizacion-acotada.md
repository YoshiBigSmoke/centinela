# ADR-005: Ofuscación — normalización acotada y aceptar el límite

## Contexto
Los patrones estáticos se evaden con base64, hex, homoglifos o indirección en lenguaje natural. Normalizar cada vez más profundo es una carrera que se pierde: el modelo decodifica cosas que ningún detector va a decodificar (acrósticos, traducciones, acertijos).

## Decisión
- Normalización barata y en tiempo lineal: NFKC; quitar caracteres invisibles **y registrar que estaban**; plegar homoglifos (tabla de *confusables* de Unicode); minúsculas; colapsar espacios.
- Decodificar base64, hex y percent-encoding en bloques de al menos N caracteres, **un solo nivel**, con límite de bytes, y volver a escanear.
- **La ofuscación es señal por sí misma:** lenguaje natural codificado en medio de prosa da amarillo, diga lo que diga.
- Se documenta que la indirección en lenguaje natural no es detectable estáticamente. La garantía para ese caso la da ADR-006.

## Consecuencias

### Positivas
- Costo acotado y predecible.
- Atrapa la ofuscación perezosa, que es la más común.

### Negativas
- Un atacante dedicado pasa el detector. Es esperado y está declarado.

### Alternativas consideradas
- **Decodificación recursiva profunda:** sin fin, cara, y el atacante siempre gana.
- **Clasificador ML (Prompt Guard 2):** capa futura opcional. Los ataques adaptativos también lo evaden (*The Attacker Moves Second*, 2025).

## Estado
Aceptada

## Fecha
2026-11-07
