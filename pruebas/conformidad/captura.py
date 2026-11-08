# Addon de mitmproxy para las pruebas de conformidad de Centinela.
# Inspecciona cada cuerpo EN MEMORIA y solo registra si aparecen los tokens.
# Nunca guarda cuerpos, cabeceras, prompts ni identificadores de cuenta.
import json
import os
import re
import time

from mitmproxy import http

D = os.environ["CONF_DIR"]
TOK = json.load(open(os.path.join(D, "tokens.json")))
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
ID_LARGO = re.compile(r"/(?=[^/]{12,})(?=[^/]*(?:\d|[A-Z]))[^/]+")  # segmentos largos con mayúsculas o dígitos (ids)


def cadenas(x):
    """Todas las cadenas de un JSON ya decodificado (incluye claves)."""
    if isinstance(x, str):
        yield x
    elif isinstance(x, list):
        for i in x:
            yield from cadenas(i)
    elif isinstance(x, dict):
        for k, v in x.items():
            yield k
            yield from cadenas(v)


def request(flow: http.HTTPFlow) -> None:
    try:
        caso = open(os.path.join(D, "caso_actual.txt")).read().strip()
    except OSError:
        caso = "?"
    ruta = UUID.sub("<uuid>", flow.request.path.split("?")[0])
    ruta = ID_LARGO.sub("/<id>", ruta)
    texto = flow.request.get_text(strict=False) or ""
    fila = {
        "ts": round(time.time(), 3),
        "caso": caso,
        "host": flow.request.pretty_host,
        "ruta": ruta,
        "bytes": len(texto),
        "orig_literal": TOK["original"] in texto,
        "can_literal": TOK["canario"] in texto,
    }
    try:
        todo = "\n".join(cadenas(json.loads(texto)))
        fila.update(json=True, orig_json=TOK["original"] in todo, can_json=TOK["canario"] in todo)
    except ValueError:
        fila.update(json=False, orig_json=False, can_json=False)
    with open(os.path.join(D, "resultados.jsonl"), "a") as f:
        f.write(json.dumps(fila) + "\n")
    marca = "ORIGINAL" if (fila["orig_literal"] or fila["orig_json"]) else ("canario" if (fila["can_literal"] or fila["can_json"]) else "-")
    print(f"[{caso}] {fila['host']}{ruta} {fila['bytes']}B -> {marca}", flush=True)
