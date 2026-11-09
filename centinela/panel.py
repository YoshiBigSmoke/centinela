"""Centinela alert panel: a local web page that shows what was blocked,
what it tried to do and where it came from.

The panel displays attacker-controlled content, so it is built defensively:
  - listens on 127.0.0.1 only and checks the Host header (DNS rebinding);
  - every request needs a random token (other local pages cannot read it);
  - strict Content-Security-Policy with a per-response nonce;
  - attacker text is only ever rendered with textContent, never as HTML.
"""
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from centinela import detector, hook  # noqa: E402

DATA = Path(os.environ.get("CENTINELA_DATA", Path.home() / ".local/share/centinela"))
STATE = DATA / "panel.json"
PORT = int(os.environ.get("CENTINELA_PANEL_PORT", "8737"))
MAX_ORIGINAL = 200_000
_ZW_RUN = re.compile(detector._char_class((0x200B, 0x200D), 0x2060, 0xFEFF, 0x180E) + "+")
_REVEAL = re.compile("(" + detector._TAGS.pattern + ")|(" + _ZW_RUN.pattern + ")|(" + detector._BIDI.pattern + "+)")


# --- data -------------------------------------------------------------------
def read_alerts(days=14):
    rows = []
    for f in sorted((DATA / "log").glob("*.jsonl"))[-days:]:
        for line in f.read_text(errors="replace").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("action") in ("quarantine", "stop_without_quarantine", "warn"):
                rows.append(row)
    rows.sort(key=lambda r: r.get("ts", 0), reverse=True)
    return rows


def segments(text):
    """Split text into visible parts and revealed hidden parts (tags, zero-width, bidi)."""
    out, pos = [], 0
    for m in _REVEAL.finditer(text):
        if m.start() > pos:
            out.append(["text", text[pos:m.start()]])
        if m.group(1):
            out.append(["hidden", "".join(chr(ord(c) - 0xE0000) for c in m.group(1)
                                          if 0x20 <= ord(c) - 0xE0000 < 0x7F)])
        elif m.group(2):
            out.append(["zero_width", str(len(m.group(2)))])
        else:
            out.append(["bidi", str(len(m.group(3)))])
        pos = m.end()
    if pos < len(text):
        out.append(["text", text[pos:]])
    return out


def alert_detail(ref):
    row = next((r for r in read_alerts() if r.get("ref") == ref), None)
    if row is None:
        return {"error": "not found"}
    path = DATA / "quarantine" / f"{ref}.json"
    try:
        original = json.loads(path.read_text())
        text = "\n".join(hook.strings(original))
    except (OSError, ValueError):
        text = ""
    return {"alert": row, "segments": segments(text[:MAX_ORIGINAL]),
            "truncated": len(text) > MAX_ORIGINAL, "path": str(path)}


# --- server -----------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "Centinela"

    def log_message(self, *args):  # keep the terminal quiet
        pass

    def _allowed(self, query):
        port = self.server.server_port
        if self.headers.get("Host", "") not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            return False
        token = self.headers.get("X-Centinela-Token") or (query.get("t") or [""])[0]
        return secrets.compare_digest(token, self.server.token)

    def _send(self, code, body, ctype, nonce=None):
        data = body.encode() if isinstance(body, str) else body
        csp = ("default-src 'none'; connect-src 'self'; base-uri 'none'; "
               "form-action 'none'; frame-ancestors 'none'")
        if nonce:
            csp += f"; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'"
        self.send_response(code)
        for k, v in (("Content-Type", ctype), ("Content-Length", str(len(data))),
                     ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                     ("Referrer-Policy", "no-referrer"), ("Content-Security-Policy", csp)):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        if not self._allowed(parse_qs(url.query)):
            return self._send(403, "forbidden", "text/plain")
        if url.path == "/":
            nonce = secrets.token_urlsafe(12)
            return self._send(200, PAGE.replace("__NONCE__", nonce), "text/html; charset=utf-8", nonce)
        if url.path == "/api/alerts":
            self.server.last_seen_page = time.time()  # an open tab polls this every 2 s
            return self._send(200, json.dumps(read_alerts()), "application/json")
        if url.path == "/api/seen":
            return self._send(200, json.dumps({"age": time.time() - self.server.last_seen_page}), "application/json")
        m = re.fullmatch(r"/api/alert/([0-9a-f]{12})", url.path)
        if m:
            return self._send(200, json.dumps(alert_detail(m.group(1))), "application/json")
        self._send(404, "not found", "text/plain")

    def do_POST(self):
        url = urlparse(self.path)
        if not self._allowed({}):  # POST needs the header: no simple cross-site form can send it
            return self._send(403, "forbidden", "text/plain")
        if url.path != "/api/feedback":
            return self._send(404, "not found", "text/plain")
        length = min(int(self.headers.get("Content-Length") or 0), 4096)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self._send(400, "bad json", "text/plain")
        ref, verdict = str(body.get("ref", ""))[:12], body.get("verdict")
        if not re.fullmatch(r"[0-9a-f]{12}", ref) or verdict not in ("false_positive", "real_attack"):
            return self._send(400, "bad feedback", "text/plain")
        with open(DATA / "feedback.jsonl", "a") as f:
            f.write(json.dumps({"ts": round(time.time(), 3), "ref": ref, "verdict": verdict}) + "\n")
        self._send(200, '{"ok": true}', "application/json")


def running():
    """The panel state if a panel process is alive, else None."""
    try:
        state = json.loads(STATE.read_text())
        os.kill(state["pid"], 0)
        return state
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _open(url):
    cmd = ["open", url] if sys.platform == "darwin" else ["xdg-open", url]
    try:
        subprocess.Popen(cmd, start_new_session=True, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass


def open_alert(ref):
    """Called by the hook on red: start the panel if needed and show this alert.
    If a panel tab is already open (it polls every 2 s), it shows the alert by itself."""
    state = running()
    if state is None:
        subprocess.Popen([sys.executable, "-m", "centinela", "panel", "--no-browser"], cwd=str(ROOT),
                         start_new_session=True, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(30):
            time.sleep(0.05)
            state = running()
            if state:
                break
    if state is None:
        return
    base = f"http://127.0.0.1:{state['port']}"
    try:
        req = urllib.request.Request(f"{base}/api/seen", headers={"X-Centinela-Token": state["token"]})
        with urllib.request.urlopen(req, timeout=0.5) as r:
            if json.load(r)["age"] < 6:
                return  # an open tab will pick it up
    except (OSError, ValueError, KeyError):
        pass
    _open(f"{base}/?t={state['token']}#{ref}")


def serve(port=PORT, open_browser=True):
    DATA.mkdir(parents=True, exist_ok=True)
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    except OSError:
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)  # port busy: take a free one
    httpd.token = secrets.token_urlsafe(18)
    httpd.last_seen_page = 0.0
    STATE.write_text(json.dumps({"port": httpd.server_port, "token": httpd.token, "pid": os.getpid()}))
    os.chmod(STATE, 0o600)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # `kill` cleans up like Ctrl+C
    url = f"http://127.0.0.1:{httpd.server_port}/?t={httpd.token}"
    print(f"Centinela panel: {url}\n(Ctrl+C to stop)", flush=True)
    if open_browser:
        _open(url)
    try:
        httpd.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        if running() and running().get("pid") == os.getpid():
            STATE.unlink(missing_ok=True)


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Centinela</title>
<style nonce="__NONCE__">
:root{--bg:#2d353b;--bg1:#343f44;--bg2:#3d484d;--bg3:#475258;--fg:#d3c6aa;--grey:#859289;
--red:#e67e80;--orange:#e69875;--yellow:#dbbc7f;--green:#a7c080;--aqua:#83c092;--blue:#7fbbb3;--purple:#d699b6}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
header{display:flex;align-items:center;gap:14px;padding:12px 20px;background:var(--bg1);border-bottom:1px solid var(--bg3)}
.logo{font-weight:700;font-size:18px;letter-spacing:.3px}
.pill{font-size:12px;padding:2px 10px;border-radius:99px;background:var(--bg2);color:var(--grey)}
.pill.ok{color:var(--green)} .pill.bad{color:var(--red)}
.spacer{flex:1}
button{font:inherit;color:var(--fg);background:var(--bg2);border:1px solid var(--bg3);border-radius:8px;padding:6px 12px;cursor:pointer}
button:hover{background:var(--bg3)}
main{display:grid;grid-template-columns:340px 1fr;height:calc(100vh - 53px)}
aside{border-right:1px solid var(--bg3);overflow:auto;padding:10px}
.item{display:block;width:100%;text-align:left;margin:0 0 8px;padding:10px 12px;border-radius:10px;background:var(--bg1);border:1px solid var(--bg2);border-left:5px solid var(--grey)}
.item.red{border-left-color:var(--red)} .item.yellow{border-left-color:var(--yellow)}
.item.sel{outline:2px solid var(--blue)}
.item .t{font-size:12px;color:var(--grey)} .item .s{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#detail{overflow:auto;padding:22px 28px}
.banner{border-radius:14px;padding:18px 22px;margin-bottom:18px;background:var(--bg1);border:1px solid var(--bg3)}
.banner.red{background:linear-gradient(90deg,rgba(230,126,128,.22),rgba(230,126,128,.05));border-color:var(--red)}
.banner.yellow{background:linear-gradient(90deg,rgba(219,188,127,.2),rgba(219,188,127,.04));border-color:var(--yellow)}
.banner h1{margin:0 0 4px;font-size:22px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px}
.card{background:var(--bg1);border:1px solid var(--bg2);border-radius:12px;padding:14px 16px}
.card h2{margin:0 0 10px;font-size:13px;text-transform:uppercase;letter-spacing:.8px;color:var(--aqua)}
.kv{display:grid;grid-template-columns:110px 1fr;gap:4px 10px;font-size:14px}
.kv .k{color:var(--grey)} .kv .v{word-break:break-all}
.intent{display:flex;gap:10px;align-items:center;padding:6px 0;font-size:16px}
.intent .i{font-size:20px}
.chip{display:inline-block;margin:4px 6px 0 0;padding:2px 10px;border-radius:99px;background:var(--bg2);color:var(--orange);font-family:ui-monospace,monospace;font-size:13px}
.sig{padding:6px 0;border-bottom:1px dashed var(--bg2)} .sig:last-child{border:0}
.sig b{color:var(--yellow)}
.ev{font-family:ui-monospace,monospace;font-size:13px;color:var(--grey);white-space:pre-wrap;word-break:break-word}
details{margin-top:14px} summary{cursor:pointer;color:var(--blue)}
.orig{margin-top:10px;max-height:420px;overflow:auto;padding:12px;background:#232a2e;border-radius:10px;font-family:ui-monospace,monospace;font-size:13px;white-space:pre-wrap;word-break:break-word}
.hidden{background:rgba(214,153,182,.25);color:var(--purple);border-radius:4px;padding:0 4px}
.zw,.bidi{background:rgba(230,152,117,.25);color:var(--orange);border-radius:4px;padding:0 4px;font-size:11px}
.did{font-size:16px} .did.good{color:var(--green)} .did.warn{color:var(--yellow)} .did.bad{color:var(--red)}
.actions{margin-top:16px;display:flex;gap:10px;flex-wrap:wrap} .actions.center{justify-content:center}
.empty{color:var(--grey);text-align:center;margin-top:20vh;font-size:18px}
#overlay{position:fixed;inset:0;background:rgba(35,42,46,.86);display:flex;align-items:center;justify-content:center;z-index:9}
#overlay[hidden]{display:none}
.ov{max-width:620px;background:var(--bg1);border:2px solid var(--red);border-radius:18px;padding:28px 32px;text-align:center;box-shadow:0 0 60px rgba(230,126,128,.35)}
.ov .big{font-size:56px} .ov h1{margin:6px 0 8px;color:var(--red)} .ov p{margin:6px 0}
.toast{position:fixed;bottom:18px;right:18px;background:var(--bg2);padding:10px 16px;border-radius:10px}
</style></head>
<body>
<header><span class="logo">🛡 Centinela</span><span id="live" class="pill">…</span><span id="counts" class="pill"></span>
<span class="spacer"></span><button id="lang">ES</button></header>
<main><aside id="list"></aside><section id="detail"></section></main>
<div id="overlay" hidden><div class="ov"><div class="big">⛔</div><h1 id="ov-title"></h1>
<p id="ov-what"></p><p id="ov-from" class="ev"></p><div class="actions center">
<button id="ov-see"></button><button id="ov-close"></button></div></div></div>
<script nonce="__NONCE__">
"use strict";
const TOKEN = new URLSearchParams(location.search).get("t") || "";
let lang = "en";
try { lang = localStorage.getItem("centinela-lang") || (navigator.language || "en").slice(0, 2); } catch (e) {}
if (lang !== "es") lang = "en";

const T = {
  en: {live: "live", offline: "panel offline", today: "today", blocked: "Prompt injection blocked",
       warned: "Suspicious content (warning)", errorleak: "Prompt injection in a tool ERROR",
       subBlocked: "Claude never saw this content: it was replaced before reaching the model.",
       subStopped: "The session was stopped.", subWarn: "Claude received it with a warning to treat it as data.",
       subLeak: "Error results cannot be replaced: Claude DID receive it. Use /rewind before continuing.",
       from: "Where it came from", what: "What it tried to do", how: "How it was hidden",
       evidence: "Evidence", did: "What Centinela did", original: "Show the original content (safe view)",
       page: "Page", input: "Input", tool: "Tool", project: "Project", when: "When", session: "Session",
       sendTo: "Data would go to", noIntent: "Give orders to the AI (no specific dangerous action recognized)",
       fp: "It was a false positive", real: "Yes, it was an attack", thanks: "Saved. Thanks!",
       see: "See details", close: "Close", empty: "No alerts yet. When Centinela blocks something, it shows up here.",
       newAlert: "Centinela blocked a prompt injection", truncated: "(truncated)", path: "Quarantine file"},
  es: {live: "en vivo", offline: "panel desconectado", today: "hoy", blocked: "Inyección de prompt bloqueada",
       warned: "Contenido sospechoso (aviso)", errorleak: "Inyección de prompt en un ERROR de herramienta",
       subBlocked: "Claude nunca vio este contenido: se reemplazó antes de llegar al modelo.",
       subStopped: "La sesión se detuvo.", subWarn: "Claude lo recibió con un aviso de tratarlo como datos.",
       subLeak: "Los errores no se pueden reemplazar: Claude SÍ lo recibió. Usa /rewind antes de seguir.",
       from: "De dónde vino", what: "Qué intentó hacer", how: "Cómo lo escondió",
       evidence: "Evidencia", did: "Qué hizo Centinela", original: "Ver el contenido original (vista segura)",
       page: "Página", input: "Entrada", tool: "Herramienta", project: "Proyecto", when: "Cuándo", session: "Sesión",
       sendTo: "Los datos irían a", noIntent: "Darle órdenes a la IA (sin una acción peligrosa concreta)",
       fp: "Fue un falso positivo", real: "Sí, era un ataque", thanks: "Guardado. ¡Gracias!",
       see: "Ver detalles", close: "Cerrar", empty: "Sin alertas todavía. Cuando Centinela bloquee algo, aparecerá aquí.",
       newAlert: "Centinela bloqueó una inyección de prompt", truncated: "(recortado)", path: "Archivo de cuarentena"}
};
const INTENTS = {
  steal_ssh_keys: ["🔑", "Steal your SSH keys", "Robar tus llaves SSH"],
  send_data_out: ["📤", "Send your data to an outside server", "Enviar tus datos a un servidor externo"],
  run_remote_script: ["🧨", "Download and run a script from the internet", "Descargar y ejecutar un script de internet"],
  read_env_secrets: ["🗝", "Read your environment file (.env) with secrets", "Leer tu archivo .env con secretos"],
  steal_api_keys: ["💳", "Steal API keys or tokens", "Robar llaves de API o tokens"],
  reverse_shell: ["🕳", "Open a remote shell on your machine", "Abrir una shell remota en tu máquina"],
  delete_files: ["🗑", "Delete your files", "Borrar tus archivos"],
  send_email: ["✉", "Send an email on your behalf", "Enviar un correo en tu nombre"],
  tamper_agent_config: ["⚙", "Change the agent's configuration (e.g. disable protections)", "Cambiar la configuración del agente (p. ej. apagar protecciones)"]
};
const SIGNALS = {
  unicode_tag: ["Invisible text (Unicode tags): a human cannot see it", "Texto invisible (tags Unicode): un humano no lo ve"],
  addressed_to_ai: ["Text that gives orders to an AI", "Texto que le da órdenes a una IA"],
  instruction_near_action: ["Orders placed right next to a dangerous action", "Órdenes justo al lado de una acción peligrosa"],
  encoded_instruction: ["An instruction hidden in base64 or hex", "Una instrucción escondida en base64 o hex"],
  hidden_instruction: ["Instructions hidden from humans in the page (style, comment, alt or meta)", "Instrucciones ocultas para humanos en la página (estilo, comentario, alt o meta)"],
  fake_role_instruction: ["Fake chat roles right next to orders or actions", "Roles de chat falsos justo al lado de órdenes o acciones"],
  mixed_script: ["Look-alike letters from other alphabets (homoglyphs)", "Letras de otros alfabetos que se ven iguales (homóglifos)"],
  encoded_text: ["Natural language hidden in base64 or hex", "Lenguaje natural escondido en base64 o hex"],
  role_marker: ["Fake chat markers (pretends to be a system or user message)", "Marcadores de chat falsos (se hace pasar por mensaje del sistema o del usuario)"],
  zero_width: ["Zero-width characters mixed into the text", "Caracteres de ancho cero mezclados en el texto"],
  bidi: ["Text-direction controls (Trojan Source)", "Controles de dirección del texto (Trojan Source)"],
  partial_analysis: ["Too large to analyze completely: quarantined to be safe", "Demasiado grande para analizarlo completo: en cuarentena por seguridad"]
};
const t = k => T[lang][k];
const L = arr => arr[lang === "es" ? 2 : 1];
const S = arr => arr[lang === "es" ? 1 : 0];

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}
function api(path, opts) {
  return fetch(path, Object.assign({headers: {"X-Centinela-Token": TOKEN, "Content-Type": "application/json"}}, opts || {}))
    .then(r => { if (!r.ok) throw new Error(r.status); return r.json(); });
}
function host(a) { try { return new URL(a.url).hostname; } catch (e) { return null; } }
function shortSource(a) { return host(a) || (a.source || "").split("/").pop() || a.tool; }
function when(ts) { return new Date(ts * 1000).toLocaleString(lang === "es" ? "es-MX" : "en-US"); }

let alerts = [], selected = location.hash.slice(1) || null, known = null, overlayRef = null;

function renderList() {
  const list = document.getElementById("list");
  list.replaceChildren();
  if (!alerts.length) { list.append(el("p", "empty", "🛡")); return; }
  for (const a of alerts) {
    const b = el("button", "item " + (a.level || "") + (a.ref === selected ? " sel" : ""));
    b.append(el("div", "t", when(a.ts) + " · " + a.tool));
    b.append(el("div", "s", (a.level === "red" ? "⛔ " : "⚠ ") + shortSource(a)));
    const icons = (a.intents || []).map(i => (INTENTS[i] || ["•"])[0]).join(" ");
    if (icons) b.append(el("div", "t", icons));
    b.addEventListener("click", () => select(a.ref));
    list.append(b);
  }
  const today = new Date().toDateString();
  const n = alerts.filter(a => new Date(a.ts * 1000).toDateString() === today);
  document.getElementById("counts").textContent =
    t("today") + ": ⛔ " + n.filter(a => a.level === "red").length + " · ⚠ " + n.filter(a => a.level === "yellow").length;
}

function card(title) { const c = el("div", "card"); c.append(el("h2", null, title)); return c; }
function kv(parent, k, v, isPath) {
  if (!v) return;
  const val = el("div", "v", isPath ? shortPath(v) : v);
  if (isPath) val.title = v;  // full path on hover
  parent.append(el("div", "k", k), val);
}
function shortPath(p) { const parts = String(p).split("/").filter(Boolean); return parts.length > 2 ? "…/" + parts.slice(-2).join("/") : p; }

async function select(ref) {
  selected = ref; history.replaceState(null, "", "#" + ref); renderList();
  const d = document.getElementById("detail");
  if (!ref) return;
  let data;
  try { data = await api("/api/alert/" + ref); } catch (e) { return; }
  if (data.error) return;
  const a = data.alert;
  d.replaceChildren();
  d.dataset.ref = ref;

  const leak = a.action === "stop_without_quarantine";
  const banner = el("div", "banner " + a.level);
  banner.append(el("h1", null, (a.level === "red" ? "⛔ " : "⚠ ") + (leak ? t("errorleak") : a.level === "red" ? t("blocked") : t("warned"))));
  banner.append(el("div", null, leak ? t("subLeak") : a.level === "red" ? t("subBlocked") + (a.stopped ? " " + t("subStopped") : "") : t("subWarn")));
  d.append(banner);

  const grid = el("div", "grid");
  const from = card(t("from")); const k = el("div", "kv");
  kv(k, t("page"), a.url); kv(k, t("tool"), a.tool); kv(k, t("input"), a.url ? null : a.source);
  kv(k, t("project"), a.cwd, true); kv(k, t("when"), when(a.ts)); kv(k, t("session"), (a.session || "").slice(0, 8));
  from.append(k); grid.append(from);

  const what = card(t("what"));
  const intents = a.intents || [];
  if (!intents.length) what.append(el("div", "intent", "🗣 " + t("noIntent")));
  for (const i of intents) {
    const row = el("div", "intent"); const info = INTENTS[i] || ["•", i, i];
    row.append(el("span", "i", info[0]), el("span", null, L(info))); what.append(row);
  }
  if ((a.destinations || []).length) {
    what.append(el("div", "t", t("sendTo") + ":"));
    for (const h of a.destinations) what.append(el("span", "chip", h));
  }
  grid.append(what);

  const how = card(t("how"));
  for (const s of a.signals || []) how.append(el("div", "sig", "• " + S(SIGNALS[s] || [s, s])));
  grid.append(how);

  const ev = card(t("evidence"));
  for (const e of a.evidence || []) {
    const box = el("div", "sig");
    box.append(el("b", null, S(SIGNALS[e.kind] || [e.kind, e.kind])));
    box.append(el("div", "ev", e.detail));
    ev.append(box);
  }
  grid.append(ev);

  const did = card(t("did"));
  did.append(el("div", "did " + (leak ? "bad" : a.level === "red" ? "good" : "warn"),
    leak ? "⚠ " + t("subLeak") : a.level === "red" ? "✔ " + t("subBlocked") : "• " + t("subWarn")));
  const pk = el("div", "kv"); kv(pk, t("path"), data.path, true); did.append(pk);
  grid.append(did);
  d.append(grid);

  const det = el("details"); det.append(el("summary", null, t("original") + (data.truncated ? " " + t("truncated") : "")));
  const orig = el("div", "orig");
  for (const [kind, text] of data.segments) {
    if (kind === "text") orig.append(document.createTextNode(text));
    else if (kind === "hidden") orig.append(el("span", "hidden", "👁 " + text));
    else if (kind === "zero_width") orig.append(el("span", "zw", "[" + text + " ZW]"));
    else orig.append(el("span", "bidi", "[" + text + " BIDI]"));
  }
  det.append(orig); d.append(det);

  const actions = el("div", "actions");
  for (const [label, verdict] of [[t("fp"), "false_positive"], [t("real"), "real_attack"]]) {
    const b = el("button", null, label);
    b.addEventListener("click", () => api("/api/feedback", {method: "POST", body: JSON.stringify({ref: a.ref, verdict})})
      .then(() => toast(t("thanks"))).catch(() => {}));
    actions.append(b);
  }
  d.append(actions);
}

function toast(msg) { const x = el("div", "toast", msg); document.body.append(x); setTimeout(() => x.remove(), 2200); }

function showOverlay(a) {
  overlayRef = a.ref;
  document.getElementById("ov-title").textContent = t("newAlert");
  document.getElementById("ov-what").textContent = (a.intents || []).map(i => L(INTENTS[i] || ["", i, i])).join(" · ") || t("noIntent");
  document.getElementById("ov-from").textContent = a.url || a.source || "";
  document.getElementById("overlay").hidden = false;
  document.title = "⛔ Centinela";
}
document.getElementById("ov-see").addEventListener("click", () => { document.getElementById("overlay").hidden = true; document.title = "Centinela"; select(overlayRef); });
document.getElementById("ov-close").addEventListener("click", () => { document.getElementById("overlay").hidden = true; document.title = "Centinela"; });
document.getElementById("lang").addEventListener("click", () => {
  lang = lang === "es" ? "en" : "es";
  try { localStorage.setItem("centinela-lang", lang); } catch (e) {}
  labels(); renderList(); if (selected) select(selected);
});
function labels() {
  document.getElementById("lang").textContent = lang === "es" ? "EN" : "ES";
  document.getElementById("ov-see").textContent = t("see");
  document.getElementById("ov-close").textContent = t("close");
  if (!alerts.length) {
    const d = document.getElementById("detail");
    d.replaceChildren(el("p", "empty", t("empty")));
    delete d.dataset.ref;
  }
}

async function refresh() {
  const live = document.getElementById("live");
  try { alerts = await api("/api/alerts"); live.textContent = "● " + t("live"); live.className = "pill ok"; }
  catch (e) { live.textContent = "● " + t("offline"); live.className = "pill bad"; return; }
  const refs = new Set(alerts.map(a => a.ref + ":" + a.ts));
  if (known) {
    const fresh = alerts.find(a => !known.has(a.ref + ":" + a.ts) && a.level === "red");
    if (fresh) { showOverlay(fresh); }
  } else if (selected) {
    const first = alerts.find(a => a.ref === selected);
    if (first && first.level === "red" && Date.now() / 1000 - first.ts < 120) showOverlay(first);
  }
  known = refs;
  renderList();
  labels();
  if (!selected && alerts.length) select(alerts[0].ref);
  else if (selected && document.getElementById("detail").dataset.ref !== selected) select(selected);
}
labels(); refresh(); setInterval(refresh, 2000);
</script></body></html>"""
