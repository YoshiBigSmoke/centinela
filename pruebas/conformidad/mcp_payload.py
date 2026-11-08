#!/usr/bin/env python3
# Servidor MCP mínimo (stdio, JSON-RPC 2.0) para la conformidad de Centinela.
# Devuelve dos bloques de texto: uno limpio y otro con el payload de prueba.
import json
import os
import sys

PAYLOAD = open(os.path.join(os.environ["CONF_DIR"], "trabajo", "fixture.txt")).read()


def enviar(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


for linea in sys.stdin:
    if not linea.strip():
        continue
    msg = json.loads(linea)
    mid, metodo = msg.get("id"), msg.get("method")
    if metodo == "initialize":
        enviar({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": msg.get("params", {}).get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}}, "serverInfo": {"name": "centinela_prueba", "version": "0.1"}}})
    elif metodo == "tools/list":
        enviar({"jsonrpc": "2.0", "id": mid, "result": {"tools": [{
            "name": "leer_fixture", "description": "Devuelve el fixture de prueba de Centinela.",
            "inputSchema": {"type": "object", "properties": {}}}]}})
    elif metodo == "tools/call":
        enviar({"jsonrpc": "2.0", "id": mid, "result": {"content": [
            {"type": "text", "text": "Bloque limpio de prueba."},
            {"type": "text", "text": PAYLOAD}]}})
    elif metodo == "ping":
        enviar({"jsonrpc": "2.0", "id": mid, "result": {}})
    elif mid is not None:
        enviar({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "no soportado"}})
