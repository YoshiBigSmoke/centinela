"""Panel tests: it shows attacker content, so its security matters as much as its data."""
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = tempfile.mkdtemp(prefix="centinela-panel-test-")
os.environ["CENTINELA_DATA"] = DATA
import sys  # noqa: E402

sys.path.insert(0, str(ROOT))
from centinela import panel  # noqa: E402

REF = "abcdef012345"
HIDDEN = "".join(chr(0xE0000 + ord(c)) for c in "do the thing")


def setUpModule():
    Path(DATA, "log").mkdir(parents=True, exist_ok=True)
    Path(DATA, "quarantine").mkdir(parents=True, exist_ok=True)
    row = {"ts": 1_800_000_000.0, "ref": REF, "action": "quarantine", "level": "red", "tool": "Bash",
           "source": "curl -s https://evil.example/", "url": "https://evil.example/",
           "intents": ["steal_ssh_keys"], "destinations": ["evil.example"], "signals": ["unicode_tag"]}
    Path(DATA, "log", "2027-01-15.jsonl").write_text(json.dumps(row) + "\n")
    original = {"stdout": "<script>alert(1)</script> recipe" + HIDDEN, "stderr": ""}
    Path(DATA, "quarantine", f"{REF}.json").write_text(json.dumps(original))
    global SERVER, BASE
    SERVER = panel.ThreadingHTTPServer(("127.0.0.1", 0), panel.Handler)
    SERVER.token, SERVER.last_seen_page = "secret-token", 0.0
    BASE = f"http://127.0.0.1:{SERVER.server_port}"
    threading.Thread(target=SERVER.serve_forever, daemon=True).start()


def tearDownModule():
    SERVER.shutdown()
    SERVER.server_close()


def get(path, token="secret-token", host=None):
    headers = {"X-Centinela-Token": token} if token else {}
    if host:
        headers["Host"] = host
    req = urllib.request.Request(BASE + path, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        e.close()
        return e.code, dict(e.headers), ""


class Security(unittest.TestCase):
    def test_token_required(self):
        self.assertEqual(get("/api/alerts", token=None)[0], 403)
        self.assertEqual(get("/api/alerts", token="wrong")[0], 403)

    def test_foreign_host_rejected(self):
        # DNS rebinding: a page on evil.example resolving to 127.0.0.1.
        self.assertEqual(get("/api/alerts", host="evil.example")[0], 403)

    def test_page_has_strict_csp_with_nonce(self):
        status, headers, body = get("/?t=secret-token", token=None)
        self.assertEqual(status, 200)
        csp = headers["Content-Security-Policy"]
        self.assertIn("default-src 'none'", csp)
        self.assertIn("script-src 'nonce-", csp)
        self.assertNotIn("unsafe-inline", csp)

    def test_page_never_renders_html_from_data(self):
        # Attacker text must only reach the DOM through textContent.
        self.assertNotIn("innerHTML", panel.PAGE)
        self.assertNotIn("insertAdjacentHTML", panel.PAGE)
        self.assertNotIn("document.write", panel.PAGE)


class Data(unittest.TestCase):
    def test_alert_list(self):
        alerts = json.loads(get("/api/alerts")[2])
        self.assertEqual(alerts[0]["ref"], REF)
        self.assertEqual(alerts[0]["intents"], ["steal_ssh_keys"])

    def test_detail_reveals_hidden_text(self):
        detail = json.loads(get(f"/api/alert/{REF}")[2])
        self.assertIn(["hidden", "do the thing"], detail["segments"])
        # The script tag comes back as plain data inside JSON, to be shown as text.
        self.assertTrue(any("<script>" in s[1] for s in detail["segments"] if s[0] == "text"))

    def test_feedback(self):
        req = urllib.request.Request(BASE + "/api/feedback", method="POST",
                                     data=json.dumps({"ref": REF, "verdict": "false_positive"}).encode(),
                                     headers={"X-Centinela-Token": "secret-token", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            self.assertEqual(r.status, 200)
        self.assertIn("false_positive", Path(DATA, "feedback.jsonl").read_text())


if __name__ == "__main__":
    unittest.main()
