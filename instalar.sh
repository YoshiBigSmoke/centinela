#!/usr/bin/env bash
# Instalador de Centinela para Claude Code.
#   ./instalar.sh --probar       crea ~/.config/centinela/settings.json y te da el comando
#                                para usarlo SOLO en una sesión (no toca tu configuración)
#   ./instalar.sh --instalar     agrega los hooks a ~/.claude/settings.json (con respaldo)
#   ./instalar.sh --desinstalar  quita los hooks de Centinela de ~/.claude/settings.json
set -euo pipefail

R='\033[31m'; G='\033[32m'; Y='\033[33m'; B='\033[34m'; W='\033[1m'; N='\033[0m'
titulo() { echo -e "\n${B}${W}━━ $* ━━${N}"; }
ok()     { echo -e "  ${G}✔${N} $*"; }
err()    { echo -e "  ${R}✘${N} $*"; }
warn()   { echo -e "  ${Y}⚠${N} $*"; }

REPO="$(cd "$(dirname "$0")" && pwd)"
HOOK="python3 $REPO/centinela/hook.py"
MATCHER="Read|Grep|Bash|WebFetch|WebSearch|mcp__.*"
USUARIO="$HOME/.claude/settings.json"
PRUEBA="$HOME/.config/centinela/settings.json"

fusionar() {  # archivo accion(agregar|quitar)
  python3 - "$1" "$2" "$HOOK" "$MATCHER" <<'EOF'
import json, os, sys
ruta, accion, hook, matcher = sys.argv[1:]
datos = json.load(open(ruta)) if os.path.exists(ruta) else {}
hooks = datos.setdefault("hooks", {})
cambios = 0
for evento in ("PostToolUse", "PostToolUseFailure"):
    lista = hooks.setdefault(evento, [])
    antes = len(lista)
    lista[:] = [g for g in lista if not any("centinela/hook.py" in h.get("command", "") for h in g.get("hooks", []))]
    cambios += antes - len(lista)
    if accion == "agregar":
        lista.append({"matcher": matcher, "hooks": [{"type": "command", "command": hook, "timeout": 30}]})
        cambios += 1
    if not lista:
        del hooks[evento]
if not hooks:
    datos.pop("hooks", None)
os.makedirs(os.path.dirname(ruta), exist_ok=True)
json.dump(datos, open(ruta, "w"), indent=2, ensure_ascii=False)
print(cambios)
EOF
}

titulo "Centinela"
python3 -m unittest discover -s "$REPO/pruebas" -q 2>/dev/null && ok "pruebas unitarias en verde" || { err "las pruebas unitarias fallan: no instalo"; exit 1; }

case "${1:-}" in
  --probar)
    fusionar "$PRUEBA" agregar >/dev/null
    ok "configuración de prueba escrita en $PRUEBA"
    echo -e "\n  Abre una sesión protegida con:\n    ${W}claude --settings $PRUEBA${N}\n"
    echo "  Tu ~/.claude/settings.json no se tocó." ;;
  --instalar)
    cp "$USUARIO" "$USUARIO.antes-de-centinela.$(date +%Y%m%d-%H%M%S)"
    ok "respaldo de tu settings.json creado"
    fusionar "$USUARIO" agregar >/dev/null
    ok "hooks PostToolUse y PostToolUseFailure agregados (matcher: $MATCHER)"
    warn "un .claude/settings.json de proyecto con disableAllHooks:true puede apagarlo (ver README)" ;;
  --desinstalar)
    n=$(fusionar "$USUARIO" quitar)
    ok "hooks de Centinela quitados ($n entradas)" ;;
  *)
    echo "  Uso: $0 --probar | --instalar | --desinstalar"; exit 1 ;;
esac
echo -e "  Registro: ~/.local/share/centinela/registro/  ·  Cuarentena: ~/.local/share/centinela/cuarentena/"
