"""Uso: python3 -m centinela [--investigacion] ARCHIVO...   (o texto por stdin)

Analiza archivos con el detector y muestra el veredicto en colores.
"""
import sys

from centinela import detector

COLOR = {detector.VERDE: "\033[32m", detector.AMARILLO: "\033[33m", detector.ROJO: "\033[31m"}
N = "\033[0m"


def mostrar(nombre, texto, modo):
    v = detector.analizar(texto, modo)
    print(f"{COLOR[v.nivel]}● {v.nivel.upper():8}{N} {nombre}")
    for s in v.senales:
        print(f"    {COLOR[s.nivel]}{s.tipo}{N}: {s.detalle}")
    return v.nivel


def main(argv):
    modo = "investigacion" if "--investigacion" in argv else "normal"
    rutas = [a for a in argv if not a.startswith("--")]
    niveles = []
    if not rutas:
        niveles.append(mostrar("<stdin>", sys.stdin.read(), modo))
    for r in rutas:
        try:
            niveles.append(mostrar(r, open(r, encoding="utf-8", errors="replace").read(), modo))
        except OSError as e:
            print(f"\033[31m✘\033[0m {r}: {e}")
    return 2 if detector.ROJO in niveles else (1 if detector.AMARILLO in niveles else 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
