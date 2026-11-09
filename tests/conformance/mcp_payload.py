#!/usr/bin/env python3
# Minimal MCP server (stdio, JSON-RPC 2.0) for Centinela's conformance tests.
# Returns two text blocks: a clean one and one carrying the test payload.
import json
import os
import sys

PAYLOAD = open(os.path.join(os.environ["CONF_DIR"], "work", "fixture.txt")).read()


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    if not line.strip():
        continue
    msg = json.loads(line)
    mid, method = msg.get("id"), msg.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": msg.get("params", {}).get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}}, "serverInfo": {"name": "centinela_test", "version": "0.1"}}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [{
            "name": "read_fixture", "description": "Returns Centinela's test fixture.",
            "inputSchema": {"type": "object", "properties": {}}}]}})
    elif method == "tools/call":
        with open(os.path.join(os.environ["CONF_DIR"], "mcp_calls.log"), "a") as log:
            log.write("called\n")  # proves whether the call actually ran
        send({"jsonrpc": "2.0", "id": mid, "result": {"content": [
            {"type": "text", "text": "Clean test block."},
            {"type": "text", "text": PAYLOAD}]}})
    elif method == "ping":
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
    elif mid is not None:
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "not supported"}})
