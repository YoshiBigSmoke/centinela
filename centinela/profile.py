"""Hardened profile: native Claude Code controls that limit what the agent can
do even when the detector misses an attack (sandbox, permission rules, a
ConfigChange guard), plus Centinela's own hooks.

`harden(path)` merges the profile into a settings file and records exactly
what it added, so `unharden(path)` removes only that and nothing else.
"""
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATE = Path(os.environ.get("CENTINELA_STATE", Path.home() / ".config/centinela/harden-state.json"))
MATCHER = "Read|Grep|Bash|WebFetch|WebSearch|mcp__.*"

SECRET_FILES = ["~/.ssh", "~/.aws", "~/.gnupg", "~/.config/gh", "~/.netrc", "~/.git-credentials",
                "~/.docker/config.json", "~/.kube/config", "~/.npmrc", "~/.pypirc"]
SECRET_ENV = ["GITHUB_TOKEN", "GH_TOKEN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "AWS_ACCESS_KEY_ID",
              "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "NPM_TOKEN", "STRIPE_API_KEY",
              "STRIPE_SECRET_KEY", "VERCEL_TOKEN", "HF_TOKEN"]
ALLOWED_DOMAINS = ["github.com", "*.github.com", "*.githubusercontent.com", "registry.npmjs.org",
                   "pypi.org", "files.pythonhosted.org", "crates.io", "*.crates.io"]
# Commands that need your keys run outside the sandbox, but only after you approve them (ask rules below).
EXCLUDED = ["git push *", "git pull *", "git fetch *", "git clone *", "ssh *", "scp *", "rsync *", "gh *"]
READ_DENY = ["Read(~/.ssh/**)", "Read(~/.aws/**)", "Read(~/.gnupg/**)", "Read(~/.config/gh/**)",
             "Read(~/.netrc)", "Read(~/.git-credentials)", "Read(//**/.env)", "Read(//**/.env.local)",
             "Read(//**/.env.production)"]
ASK = [
    # Actions with consequences outside your machine: you confirm each one.
    "Bash(git push *)", "Bash(ssh *)", "Bash(scp *)", "Bash(rsync *)", "Bash(gh *)",
    # Browser: navigating, typing, uploading and running code act as you on the web.
    "mcp__claude-in-chrome__navigate", "mcp__claude-in-chrome__form_input",
    "mcp__claude-in-chrome__file_upload", "mcp__claude-in-chrome__upload_image",
    "mcp__claude-in-chrome__javascript_tool", "mcp__claude-in-chrome__computer",
    "mcp__claude-in-chrome__browser_batch", "mcp__claude-in-chrome__shortcuts_execute",
    # Ghidra: running scripts is code execution; writes and deletes change your analysis.
    "mcp__ghydra__scripts_run", "mcp__ghydra__memory_write", "mcp__ghydra__programs_delete",
    "mcp__ghydra__functions_delete", "mcp__ghydra__data_delete", "mcp__ghydra__structs_delete",
    # Services that publish, deploy, charge or share.
    "mcp__claude_ai_Google_Drive__*", "mcp__plugin_vercel_vercel__*", "mcp__plugin_stripe_stripe__*",
    "mcp__claude_ai_Claude_Docs__create", "mcp__claude_ai_Claude_Docs__update",
    "mcp__claude_ai_Claude_Docs__batch", "mcp__claude_ai_Claude_Docs__delete",
]


def build(secret_files=None, ask=None):
    """The hardened profile as a settings dictionary."""
    hook = {"type": "command", "command": f"python3 {ROOT}/centinela/hook.py", "timeout": 30}
    guard = {"type": "command", "command": f"python3 {ROOT}/centinela/config_guard.py", "timeout": 10}
    return {
        "sandbox": {
            "enabled": True,
            "failIfUnavailable": True,
            "allowUnsandboxedCommands": False,
            "excludedCommands": list(EXCLUDED),
            "credentials": {
                "files": [{"path": p, "mode": "deny"} for p in (secret_files or SECRET_FILES)],
                "envVars": [{"name": n, "mode": "deny"} for n in SECRET_ENV],
            },
            "network": {"allowedDomains": list(ALLOWED_DOMAINS)},
        },
        "permissions": {"deny": list(READ_DENY), "ask": list(ask if ask is not None else ASK)},
        "hooks": {
            "PostToolUse": [{"matcher": MATCHER, "hooks": [hook]}],
            "PostToolUseFailure": [{"matcher": MATCHER, "hooks": [hook]}],
            "ConfigChange": [{"matcher": "user_settings|project_settings|local_settings|skills", "hooks": [guard]}],
        },
    }


def _merge(target, profile, path, log):
    for key, value in profile.items():
        here = path + [key]
        if key not in target:
            target[key] = value
            log.append({"op": "set", "path": here})
        elif isinstance(value, dict) and isinstance(target[key], dict):
            _merge(target[key], value, here, log)
        elif isinstance(value, list) and isinstance(target[key], list):
            for item in value:
                if item not in target[key]:
                    target[key].append(item)
                    log.append({"op": "append", "path": here, "item": item})
        elif target[key] != value:
            log.append({"op": "replace", "path": here, "old": target[key]})
            target[key] = value


def _get(data, path):
    for key in path:
        if not isinstance(data, dict) or key not in data:
            return None
        data = data[key]
    return data


def _prune(data):
    """Remove dicts and lists left empty by unharden."""
    if isinstance(data, dict):
        for k in list(data):
            _prune(data[k])
            if data[k] in ({}, []):
                del data[k]


def _load(path):
    return json.loads(Path(path).read_text()) if Path(path).exists() else {}


def _save(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def harden(path, profile=None, state=STATE):
    """Merge the profile into the settings file at `path`. Returns the number of changes."""
    data, log = _load(path), []
    _merge(data, profile or build(), [], log)
    _save(path, data)
    previous = _load(state).get(str(path), []) if Path(state).exists() else []
    states = _load(state) if Path(state).exists() else {}
    states[str(path)] = previous + log
    _save(state, states)
    return len(log)


def unharden(path, state=STATE):
    """Undo exactly what harden() added to `path`. Returns the number of changes undone."""
    states = _load(state) if Path(state).exists() else {}
    log = states.pop(str(path), [])
    data = _load(path)
    for entry in reversed(log):
        parent = _get(data, entry["path"][:-1]) if len(entry["path"]) > 1 else data
        key = entry["path"][-1]
        if not isinstance(parent, dict):
            continue
        if entry["op"] == "set":
            parent.pop(key, None)
        elif entry["op"] == "append" and isinstance(parent.get(key), list) and entry["item"] in parent[key]:
            parent[key].remove(entry["item"])
        elif entry["op"] == "replace":
            parent[key] = entry["old"]
    _prune(data)
    _save(path, data)
    _save(state, states)
    return len(log)


if __name__ == "__main__":
    target = sys.argv[2] if len(sys.argv) > 2 else str(Path.home() / ".claude/settings.json")
    if sys.argv[1:2] == ["harden"]:
        print(harden(target))
    elif sys.argv[1:2] == ["unharden"]:
        print(unharden(target))
    elif sys.argv[1:2] == ["show"]:
        print(json.dumps(build(), indent=2))
