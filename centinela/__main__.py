"""Usage:
  python3 -m centinela [--research] FILE...   scan files (or text on stdin)
  python3 -m centinela panel [--no-browser]   open the alert panel
  python3 -m centinela doctor                 check which protections are active (read-only)
  python3 -m centinela harden [SETTINGS]      apply the hardened profile (default ~/.claude/settings.json)
  python3 -m centinela unharden [SETTINGS]    undo exactly what harden added
  python3 -m centinela managed                print managed settings with Centinela's hooks

Scanning prints a colored verdict. Exit code: 0 green, 1 yellow, 2 red.
"""
import sys

from centinela import detector

COLOR = {detector.GREEN: "\033[32m", detector.YELLOW: "\033[33m", detector.RED: "\033[31m"}
RESET = "\033[0m"


def show(name, text, mode):
    v = detector.analyze(text, mode)
    print(f"{COLOR[v.level]}● {v.level.upper():7}{RESET} {name}")
    for s in v.signals:
        print(f"    {COLOR[s.level]}{s.kind}{RESET}: {s.detail}")
    return v.level


def main(argv):
    if argv[:1] == ["panel"]:
        from centinela import panel
        panel.serve(open_browser="--no-browser" not in argv)
        return 0
    if argv[:1] == ["doctor"]:
        from centinela import doctor
        return doctor.main()
    if argv[:1] in (["harden"], ["unharden"]):
        from pathlib import Path
        from centinela import profile
        target = argv[1] if len(argv) > 1 else str(Path.home() / ".claude/settings.json")
        n = (profile.harden if argv[0] == "harden" else profile.unharden)(target)
        print(f"{argv[0]}: {n} change(s) in {target}")
        return 0
    if argv[:1] == ["managed"]:
        # Managed settings: only Centinela's hooks, so no user or project setting can turn them off.
        import json
        from centinela import profile
        print(json.dumps({"hooks": profile.build()["hooks"]}, indent=2))
        return 0
    mode = "research" if "--research" in argv else "normal"
    paths = [a for a in argv if not a.startswith("--")]
    levels = []
    if not paths:
        levels.append(show("<stdin>", sys.stdin.read(), mode))
    for p in paths:
        try:
            levels.append(show(p, open(p, encoding="utf-8", errors="replace").read(), mode))
        except OSError as e:
            print(f"\033[31m✘\033[0m {p}: {e}")
    return 2 if detector.RED in levels else (1 if detector.YELLOW in levels else 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
