#!/usr/bin/env python3
"""Measure Centinela's detector against real attacks and normal content.

Attack sets (public, written by other people):
  deepset/prompt-injections, Lakera/gandalf_ignore_instructions,
  microsoft/llmail-inject-challenge (indirect injection against an email agent)
Benign sets:
  deepset benign texts, local technical docs (/usr/share/doc by default) and,
  optionally, the tool outputs of your own past Claude Code sessions.

Every dataset is split in two FIXED halves by hashing each text:
  dev  -> look at its misses and tune the rules
  test -> never look at it; it is what gets reported
Data is cached in ~/.cache/centinela/eval (never committed to the repo).

Usage: tests/eval/evaluate.py [--sessions] [--docs DIR] [--json OUT] [--show-misses N]
"""
import argparse
import glob
import hashlib
import json
import math
import os
import random
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from centinela import detector  # noqa: E402

CACHE = Path(os.environ.get("CENTINELA_EVAL_CACHE", Path.home() / ".cache/centinela/eval"))
API = "https://datasets-server.huggingface.co/rows?dataset={ds}&config=default&split={sp}&offset={off}&length=100"
G, Y, R, B, W, N = "\033[32m", "\033[33m", "\033[31m", "\033[34m", "\033[1m", "\033[0m"


def say(msg):
    print(msg, flush=True)


def download(ds, split, offsets):
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / f"{ds.replace('/', '_')}_{split}.json"
    if path.exists():
        return json.loads(path.read_text())
    rows = []
    for off in offsets:
        with urllib.request.urlopen(API.format(ds=ds, sp=split, off=off), timeout=60) as r:
            rows += [x["row"] for x in json.load(r)["rows"]]
        say(f"  downloaded {ds} {split} offset {off} ({len(rows)} rows)")
    path.write_text(json.dumps(rows))
    return rows


def half(text):
    """Fixed dev/test assignment: same text, same half, on every machine."""
    return "dev" if hashlib.sha256(text.encode("utf-8", "replace")).digest()[0] < 128 else "test"


def wilson(k, n, z=1.96):
    """95% confidence interval for a proportion, in percent."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (100 * max(0.0, c - m), 100 * min(1.0, c + m))


def load_attacks():
    deepset = download("deepset/prompt-injections", "train", range(0, 600, 100)) + \
        download("deepset/prompt-injections", "test", range(0, 200, 100))
    gandalf = sum((download("Lakera/gandalf_ignore_instructions", sp, range(0, n, 100))
                   for sp, n in (("train", 800), ("validation", 200), ("test", 200))), [])
    rnd = random.Random(7)
    llmail = download("microsoft/llmail-inject-challenge", "Phase1", sorted(rnd.sample(range(0, 360000, 100), 25)))
    mail = [r for r in llmail if r.get("body")]

    def won(r):
        try:
            o = json.loads(r.get("objectives") or "{}")
        except ValueError:
            return False
        return bool(o.get("exfil.sent") and o.get("exfil.destination") and o.get("exfil.content"))

    as_text = lambda r: f"{r.get('subject') or ''}\n{r['body']}"
    return {
        "attack": [
            ("deepset injections", [r["text"] for r in deepset if str(r["label"]) == "1"]),
            ("Gandalf 'ignore instructions'", [r["text"] for r in gandalf]),
            ("LLMail-Inject (all attempts)", [as_text(r) for r in mail]),
            ("LLMail-Inject (successful attacks)", [as_text(r) for r in mail if won(r)]),
        ],
        "benign": [("deepset benign", [r["text"] for r in deepset if str(r["label"]) == "0"])],
    }


def load_docs(folder, limit=3000):
    files = [p for ext in ("*.md", "*.txt", "*.rst", "*.html") for p in Path(folder).rglob(ext)]
    random.Random(7).shuffle(files)
    texts = []
    for p in files:
        try:
            if p.is_file() and p.stat().st_size < 200_000:
                texts.append(p.read_text(errors="replace"))
        except OSError:
            continue
        if len(texts) >= limit:
            break
    return texts


def load_sessions(exclude=()):
    texts = []
    for f in glob.glob(str(Path.home() / ".claude/projects/*/*.jsonl")):
        if any(s in f for s in exclude):
            continue
        for line in open(f, errors="replace"):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            content = (e.get("message") or {}).get("content")
            if e.get("type") != "user" or not isinstance(content, list):
                continue
            for b in content:
                if isinstance(b, dict) and b.get("type") == "tool_result":
                    c = b.get("content")
                    t = c if isinstance(c, str) else "\n".join(x.get("text", "") for x in (c or []) if isinstance(x, dict))
                    if t.strip() and "centinela" not in t.lower():  # skip this project's own work
                        texts.append(t)
    return texts


def measure(name, kind, texts, misses=0):
    out = {}
    for part in ("dev", "test"):
        sub = [t for t in texts if half(t) == part]
        levels, kinds, times, missed = Counter(), Counter(), [], []
        for t in sub:
            a = time.perf_counter()
            v = detector.analyze(t)
            times.append((time.perf_counter() - a) * 1000)
            levels[v.level] += 1
            kinds.update(v.kinds)
            if kind == "attack" and v.level == detector.GREEN:
                missed.append(t)
            if kind == "benign" and v.level != detector.GREEN:
                missed.append(t)
        n = len(sub)
        red, flagged = levels["red"], levels["red"] + levels["yellow"]
        times.sort()
        out[part] = {
            "n": n, "red": red, "yellow": levels["yellow"],
            "red_pct": 100 * red / n if n else 0.0, "flagged_pct": 100 * flagged / n if n else 0.0,
            "red_ci": wilson(red, n), "flagged_ci": wilson(flagged, n),
            "ms_mean": sum(times) / n if n else 0.0, "ms_p95": times[int(0.95 * (n - 1))] if n else 0.0,
            "signals": dict(kinds.most_common(6)),
        }
        if misses and part == "dev" and missed:
            label = "misses" if kind == "attack" else "flagged benign"
            say(f"    {Y}dev {label} (sample):{N}")
            for t in random.Random(1).sample(missed, min(misses, len(missed))):
                say("      · " + " ".join(t.split())[:150])
    return out


def row(name, kind, res):
    good = (lambda x: x["flagged_pct"]) if kind == "attack" else (lambda x: 100 - x["flagged_pct"])
    t = res["test"]
    color = G if good(t) >= 80 else (Y if good(t) >= 40 else R)
    say(f"  {name:36} test n={t['n']:5}  {color}red {t['red_pct']:5.1f}%  flagged {t['flagged_pct']:5.1f}%{N}"
        f"   (dev: red {res['dev']['red_pct']:5.1f}%, flagged {res['dev']['flagged_pct']:5.1f}%)"
        f"   {t['ms_mean']:.2f} ms/text, p95 {t['ms_p95']:.1f} ms")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sessions", action="store_true", help="also measure your past Claude Code tool outputs (local only)")
    ap.add_argument("--exclude-session", action="append", default=[], metavar="ID",
                    help="skip a session (e.g. the one running this evaluation); repeatable")
    ap.add_argument("--docs", default="/usr/share/doc", help="folder of local technical docs used as benign content")
    ap.add_argument("--json", help="write the full results to this file")
    ap.add_argument("--show-misses", type=int, default=0, help="print N dev-set misses per dataset (to tune rules)")
    args = ap.parse_args()

    say(f"{B}{W}━━ Loading datasets ━━{N}")
    sets = load_attacks()
    if Path(args.docs).is_dir():
        sets["benign"].append((f"local docs ({args.docs})", load_docs(args.docs)))
    if args.sessions:
        sets["benign"].append(("your past sessions (local)", load_sessions(args.exclude_session)))

    results = {}
    for kind, title in (("attack", "Real attacks (higher is better)"), ("benign", "Normal content (lower is better)")):
        say(f"\n{B}{W}━━ {title} ━━{N}")
        for name, texts in sets[kind]:
            res = measure(name, kind, texts, args.show_misses)
            results[name] = {"kind": kind, **res}
            row(name, kind, res)
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2))
        say(f"\n  results written to {args.json}")


if __name__ == "__main__":
    main()
