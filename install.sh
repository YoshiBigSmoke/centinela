#!/usr/bin/env bash
# Centinela installer for Claude Code.
#   ./install.sh --try        writes ~/.config/centinela/settings.json and prints the command
#                             to use it ONLY in one session (your configuration is untouched)
#   ./install.sh --install    adds the hooks to ~/.claude/settings.json (with a backup)
#   ./install.sh --uninstall  removes Centinela's hooks from ~/.claude/settings.json
#   ./install.sh --harden     hooks + hardened profile (sandbox, secret denies, ask rules,
#                             config guard) in ~/.claude/settings.json, with a backup
#   ./install.sh --unharden   undo exactly what --harden added
set -euo pipefail

R='\033[31m'; G='\033[32m'; Y='\033[33m'; B='\033[34m'; W='\033[1m'; N='\033[0m'
title() { echo -e "\n${B}${W}━━ $* ━━${N}"; }
ok()    { echo -e "  ${G}✔${N} $*"; }
err()   { echo -e "  ${R}✘${N} $*"; }
warn()  { echo -e "  ${Y}⚠${N} $*"; }

REPO="$(cd "$(dirname "$0")" && pwd)"
HOOK="python3 $REPO/centinela/hook.py"
MATCHER="Read|Grep|Bash|WebFetch|WebSearch|mcp__.*"
USER_SETTINGS="$HOME/.claude/settings.json"
TRY_SETTINGS="$HOME/.config/centinela/settings.json"

merge() {  # file action(add|remove)
  python3 - "$1" "$2" "$HOOK" "$MATCHER" <<'EOF'
import json, os, sys
path, action, hook, matcher = sys.argv[1:]
data = json.load(open(path)) if os.path.exists(path) else {}
hooks = data.setdefault("hooks", {})
changes = 0
for event in ("PostToolUse", "PostToolUseFailure"):
    groups = hooks.setdefault(event, [])
    before = len(groups)
    groups[:] = [g for g in groups if not any("centinela/hook.py" in h.get("command", "") for h in g.get("hooks", []))]
    changes += before - len(groups)
    if action == "add":
        groups.append({"matcher": matcher, "hooks": [{"type": "command", "command": hook, "timeout": 30}]})
        changes += 1
    if not groups:
        del hooks[event]
if not hooks:
    data.pop("hooks", None)
os.makedirs(os.path.dirname(path), exist_ok=True)
json.dump(data, open(path, "w"), indent=2, ensure_ascii=False)
print(changes)
EOF
}

link_cli() {  # `centinela doctor`, `centinela panel`… from anywhere
  mkdir -p "$HOME/.local/bin" && ln -sf "$REPO/bin/centinela" "$HOME/.local/bin/centinela"
  ok "command installed: centinela (in ~/.local/bin)"
}

title "Centinela"
python3 -m unittest discover -s "$REPO/tests" -q 2>/dev/null && ok "unit tests pass" || { err "unit tests fail: not installing"; exit 1; }

case "${1:-}" in
  --try)
    merge "$TRY_SETTINGS" add >/dev/null
    ok "trial settings written to $TRY_SETTINGS"
    echo -e "\n  Open a protected session with:\n    ${W}claude --settings $TRY_SETTINGS${N}\n"
    echo "  Your ~/.claude/settings.json was not touched." ;;
  --install)
    [ -f "$USER_SETTINGS" ] && cp "$USER_SETTINGS" "$USER_SETTINGS.before-centinela.$(date +%Y%m%d-%H%M%S)" && ok "backup of your settings.json created"
    merge "$USER_SETTINGS" add >/dev/null
    ok "PostToolUse and PostToolUseFailure hooks added (matcher: $MATCHER)"
    warn "a project .claude/settings.json with disableAllHooks:true can turn it off (see README)" ;;
  --uninstall)
    n=$(merge "$USER_SETTINGS" remove)
    ok "Centinela hooks removed ($n entries)" ;;
  --harden)
    [ -f "$USER_SETTINGS" ] && cp "$USER_SETTINGS" "$USER_SETTINGS.before-centinela-harden.$(date +%Y%m%d-%H%M%S)" && ok "backup of your settings.json created"
    PYTHONPATH="$REPO" python3 -m centinela harden "$USER_SETTINGS" | sed 's/^/  /'
    link_cli
    warn "commands now run in the sandbox; push/ssh/gh, the browser, Ghidra scripts, Drive and deploys ask first"
    warn "takes full effect in NEW Claude Code sessions; check it with: centinela doctor" ;;
  --unharden)
    PYTHONPATH="$REPO" python3 -m centinela unharden "$USER_SETTINGS" | sed 's/^/  /'
    ok "hardened profile removed (only what --harden had added)" ;;
  *)
    echo "  Usage: $0 --try | --install | --uninstall | --harden | --unharden"; exit 1 ;;
esac
echo -e "  Log: ~/.local/share/centinela/log/  ·  Quarantine: ~/.local/share/centinela/quarantine/"
