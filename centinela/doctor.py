"""`python3 -m centinela doctor`: check, row by row, whether the protections
from docs/COVERAGE.md are actually active on this machine. Read-only.

Exit code: 0 if nothing critical is missing, 1 otherwise.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from centinela import profile

G, Y, R, B, W, N = "\033[32m", "\033[33m", "\033[31m", "\033[34m", "\033[1m", "\033[0m"
OK, WARN, FAIL = "ok", "warn", "fail"
ICON = {OK: f"{G}✔{N}", WARN: f"{Y}⚠{N}", FAIL: f"{R}✘{N}"}
MANAGED = Path(os.environ.get("CENTINELA_MANAGED", "/etc/claude-code/managed-settings.json"))


def _load(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return {}


def _merge(base, extra):
    """Rough effective settings: dicts merge, lists union, later scalars win."""
    out = dict(base)
    for k, v in extra.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        elif isinstance(v, list) and isinstance(out.get(k), list):
            out[k] = out[k] + [x for x in v if x not in out[k]]
        else:
            out[k] = v
    return out


def effective(user=None, cwd=None):
    user = Path(user or Path.home() / ".claude/settings.json")
    cwd = Path(cwd or os.getcwd())
    layers = [_load(user), _load(cwd / ".claude/settings.json"), _load(cwd / ".claude/settings.local.json")]
    managed = _load(MANAGED)
    for d in sorted(MANAGED.parent.glob("managed-settings.d/*.json")) if MANAGED.parent.is_dir() else []:
        managed = _merge(managed, _load(d))
    settings = {}
    for layer in layers + [managed]:
        settings = _merge(settings, layer)
    return settings, managed


def claude_version():
    try:
        out = subprocess.run(["claude", "--version"], capture_output=True, text=True, timeout=10).stdout
        m = re.search(r"(\d+)\.(\d+)\.(\d+)", out)
        return tuple(int(x) for x in m.groups()) if m else None
    except (OSError, subprocess.SubprocessError):
        return None


def checks(settings, managed, version, env=os.environ):
    hooks = json.dumps(settings.get("hooks") or {})
    sandbox = settings.get("sandbox") or {}
    perms = settings.get("permissions") or {}
    files = {e.get("path") for e in (sandbox.get("credentials") or {}).get("files", []) if e.get("mode") == "deny"}
    deny, ask = set(perms.get("deny") or []), set(perms.get("ask") or [])
    v = ".".join(map(str, version)) if version else "unknown"
    rows = []

    def add(area, title, status, detail, fix=""):
        rows.append({"area": area, "title": title, "status": status, "detail": detail, "fix": fix})

    # Inputs
    both = all(f'"{e}"' in hooks for e in ("PostToolUse", "PostToolUseFailure")) and "centinela/hook.py" in hooks
    add("inputs", "Centinela scans tool results", OK if both else FAIL,
        "hooks installed" if both else "Centinela's hooks are not installed", "./install.sh --harden")
    add("inputs", "A project cannot turn Centinela off", OK if "centinela/hook.py" in json.dumps(managed) else WARN,
        "hooks in managed settings" if "centinela/hook.py" in json.dumps(managed)
        else "a project .claude/settings.json with disableAllHooks:true would disable it",
        f"centinela managed | sudo install -D -m 644 /dev/stdin {MANAGED}")
    mentions = env.get("CLAUDE_CODE_DISABLE_FILE_MENTIONS") == "1" and version and version >= (2, 1, 299)
    add("inputs", "@-mentioned files go through tools", OK if mentions else WARN,
        "file mentions disabled" if mentions else "@-mentions skip every hook (needs Claude Code ≥ 2.1.299)",
        "claude update && export CLAUDE_CODE_DISABLE_FILE_MENTIONS=1")
    fail_block = version and version >= (2, 1, 295)
    add("inputs", "A crashed hook blocks instead of letting results through", OK if fail_block else WARN,
        f"Claude Code {v}" + ("" if fail_block else ": onFailure:\"block\" needs ≥ 2.1.295"), "claude update")

    # Actions
    tools = shutil.which("bwrap") and shutil.which("socat")
    on = sandbox.get("enabled") is True and bool(tools)
    add("actions", "Sandbox on (OS-level limits for every command)", OK if on else FAIL,
        "enabled" if on else ("bubblewrap/socat missing" if not tools else "sandbox is off"), "./install.sh --harden")
    tmp = env.get("TMPDIR", "")
    add("actions", "The sandbox can start (short TMPDIR)", OK if len(tmp) <= 80 else WARN,
        "ok" if len(tmp) <= 80 else f"TMPDIR is {len(tmp)} chars: the sandbox's Unix sockets fail to start",
        "unset TMPDIR or point it to a short path such as /tmp")
    strict = sandbox.get("allowUnsandboxedCommands") is False and sandbox.get("failIfUnavailable") is True
    add("actions", "Commands cannot escape the sandbox", OK if strict else FAIL,
        "no unsandboxed retry, refuses to run without sandbox" if strict
        else "allowUnsandboxedCommands must be false and failIfUnavailable true", "./install.sh --harden")
    missing_files = [p for p in profile.SECRET_FILES if p not in files]
    missing_read = [r for r in profile.READ_DENY if r not in deny]
    add("actions", "Secrets unreadable (~/.ssh, tokens, .env)", OK if not (missing_files or missing_read) else FAIL,
        "all denied" if not (missing_files or missing_read)
        else f"not denied: {', '.join((missing_files + missing_read)[:4])}{'…' if len(missing_files + missing_read) > 4 else ''}",
        "./install.sh --harden")
    domains = (sandbox.get("network") or {}).get("allowedDomains")
    add("actions", "Network limited to known destinations", OK if on else FAIL,
        f"{len(domains or [])} allowed domains; anything else needs your approval" if on else "no sandbox: no network limits",
        "./install.sh --harden")
    missing_ask = [r for r in profile.ASK if r not in ask]
    add("actions", "High-impact actions need your OK (push, ssh, browser, Ghidra, Drive, deploys)",
        OK if not missing_ask else FAIL,
        "all ask rules present" if not missing_ask else f"{len(missing_ask)} missing, e.g. {missing_ask[0]}",
        "./install.sh --harden")
    guard = "centinela/config_guard.py" in hooks
    add("actions", "Mid-session changes that weaken protection are blocked", OK if guard else FAIL,
        "ConfigChange guard installed" if guard else "no ConfigChange guard", "./install.sh --harden")
    no_bypass = perms.get("disableBypassPermissionsMode") == "disable"
    add("actions", "bypassPermissions mode disabled", OK if no_bypass else WARN,
        "disabled" if no_bypass else "bypass mode would skip every prompt",
        'add "permissions": {"disableBypassPermissionsMode": "disable"} to your settings')
    return rows


def report(rows):
    for area, title in (("inputs", "What reaches the model"), ("actions", "What the agent can do")):
        print(f"\n{B}{W}━━ {title} ━━{N}")
        for r in (x for x in rows if x["area"] == area):
            print(f"  {ICON[r['status']]} {r['title']}\n      {r['detail']}")
            if r["status"] != OK and r["fix"]:
                print(f"      fix: {r['fix']}")
    fails = sum(r["status"] == FAIL for r in rows)
    warns = sum(r["status"] == WARN for r in rows)
    print(f"\n  {ICON[OK]} {len(rows) - fails - warns}   {ICON[WARN]} {warns}   {ICON[FAIL]} {fails}")
    return 1 if fails else 0


def main():
    settings, managed = effective()
    return report(checks(settings, managed, claude_version()))
