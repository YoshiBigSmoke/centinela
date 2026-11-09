#!/usr/bin/env python3
"""ConfigChange hook: block mid-session settings changes that weaken protection.

Claude Code runs it when a settings or skill file changes during a session.
If the new content turns hooks off, disables the sandbox, allows the
unsandboxed retry, switches to bypassPermissions or removes Centinela's
hooks, the change is not applied to the running session. Claude Code shows
no message for a blocked change, so Centinela notifies you on the desktop.

Changes you make on purpose (./install.sh --uninstall, unharden) take
effect in the next session. To allow them in a running one, start it with
CENTINELA_ALLOW_CONFIG_CHANGE=1.
"""
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from centinela import hook  # noqa: E402  (log + notify helpers)


def weakens(settings, source):
    """List of reasons why these settings would weaken protection (empty if fine)."""
    reasons = []
    if settings.get("disableAllHooks") is True:
        reasons.append("turns all hooks off (disableAllHooks)")
    sandbox = settings.get("sandbox") or {}
    if sandbox.get("enabled") is False:
        reasons.append("disables the sandbox")
    if sandbox.get("allowUnsandboxedCommands") is True:
        reasons.append("allows commands to retry outside the sandbox")
    if (settings.get("permissions") or {}).get("defaultMode") == "bypassPermissions":
        reasons.append("switches to bypassPermissions")
    if source == "user_settings" and "centinela/hook.py" not in json.dumps(settings.get("hooks") or {}):
        reasons.append("removes Centinela's hooks")
    return reasons


def main():
    if os.environ.get("CENTINELA_ALLOW_CONFIG_CHANGE") == "1":
        return
    event = json.load(sys.stdin)
    source, path = event.get("source", ""), event.get("file_path")
    if source == "policy_settings" or not path:
        return  # managed policy cannot be blocked, and there is nothing to read
    try:
        settings = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return  # unreadable or half-written: let Claude Code handle it
    if not isinstance(settings, dict):
        return
    reasons = weakens(settings, source)
    if not reasons:
        return
    message = f"⛔ CENTINELA blocked a settings change ({source}): it {'; '.join(reasons)}. File: {path}"
    hook.log({"ts": round(time.time(), 3), "event": "ConfigChange", "action": "config_blocked",
              "level": "red", "tool": "settings", "source": str(path), "signals": ["weaken_config"],
              "reasons": reasons, "session": event.get("session_id")})
    hook.notify("Centinela: settings change blocked", message)
    print(json.dumps({"decision": "block", "reason": message}))


if __name__ == "__main__":
    try:
        main()
    except Exception:  # a broken guard must not break the session
        pass
