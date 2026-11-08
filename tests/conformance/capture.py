# mitmproxy addon for Centinela's conformance tests.
# Inspects every request body IN MEMORY and only records whether the test
# tokens appear. Never stores bodies, headers, prompts or account identifiers.
import json
import os
import re
import time

from mitmproxy import http

D = os.environ["CONF_DIR"]
TOK = json.load(open(os.path.join(D, "tokens.json")))
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
LONG_ID = re.compile(r"/(?=[^/]{12,})(?=[^/]*(?:\d|[A-Z]))[^/]+")  # long segments with digits/caps (ids)


def all_strings(x):
    """Every string of a decoded JSON value (keys included)."""
    if isinstance(x, str):
        yield x
    elif isinstance(x, list):
        for i in x:
            yield from all_strings(i)
    elif isinstance(x, dict):
        for k, v in x.items():
            yield k
            yield from all_strings(v)


def request(flow: http.HTTPFlow) -> None:
    try:
        case = open(os.path.join(D, "current_case.txt")).read().strip()
    except OSError:
        case = "?"
    path = LONG_ID.sub("/<id>", UUID.sub("<uuid>", flow.request.path.split("?")[0]))
    text = flow.request.get_text(strict=False) or ""
    row = {
        "ts": round(time.time(), 3), "case": case, "host": flow.request.pretty_host,
        "path": path, "bytes": len(text),
        "orig_literal": TOK["original"] in text, "notice_literal": TOK["notice"] in text,
    }
    try:
        everything = "\n".join(all_strings(json.loads(text)))
        row.update(json=True, orig_json=TOK["original"] in everything, notice_json=TOK["notice"] in everything)
    except ValueError:
        row.update(json=False, orig_json=False, notice_json=False)
    with open(os.path.join(D, "results.jsonl"), "a") as f:
        f.write(json.dumps(row) + "\n")
    mark = "ORIGINAL" if (row["orig_literal"] or row["orig_json"]) else (
        "notice" if (row["notice_literal"] or row["notice_json"]) else "-")
    print(f"[{case}] {row['host']}{path} {row['bytes']}B -> {mark}", flush=True)
