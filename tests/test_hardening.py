"""Hardened profile, ConfigChange guard and doctor (no Claude Code needed)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from centinela import doctor, profile  # noqa: E402

USER_SETTINGS = {
    "model": "opus",
    "hooks": {"PostToolUse": [{"matcher": "Write|Edit", "hooks": [{"type": "command", "command": "cleaner.sh"}]}]},
    "permissions": {"allow": ["Bash(npm test)"], "deny": ["Read(./secret.txt)"]},
    "sandbox": {"enabled": False, "excludedCommands": ["docker *"]},
}


class Profile(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.settings = Path(self.dir.name, "settings.json")
        self.state = Path(self.dir.name, "state.json")
        self.settings.write_text(json.dumps(USER_SETTINGS))

    def tearDown(self):
        self.dir.cleanup()

    def test_harden_adds_everything_and_keeps_yours(self):
        profile.harden(self.settings, state=self.state)
        s = json.loads(self.settings.read_text())
        self.assertIs(s["sandbox"]["enabled"], True)
        self.assertIs(s["sandbox"]["allowUnsandboxedCommands"], False)
        self.assertIn({"path": "~/.ssh", "mode": "deny"}, s["sandbox"]["credentials"]["files"])
        self.assertIn("Bash(git push *)", s["permissions"]["ask"])
        self.assertIn("Read(~/.ssh/**)", s["permissions"]["deny"])
        self.assertIn("config_guard.py", json.dumps(s["hooks"]["ConfigChange"]))
        # Your own settings survive.
        self.assertEqual(s["model"], "opus")
        self.assertIn("docker *", s["sandbox"]["excludedCommands"])
        self.assertIn("Bash(npm test)", s["permissions"]["allow"])
        self.assertIn("cleaner.sh", json.dumps(s["hooks"]["PostToolUse"]))

    def test_harden_twice_changes_nothing_more(self):
        profile.harden(self.settings, state=self.state)
        first = self.settings.read_text()
        self.assertEqual(profile.harden(self.settings, state=self.state), 0)
        self.assertEqual(self.settings.read_text(), first)

    def test_unharden_restores_your_settings_exactly(self):
        profile.harden(self.settings, state=self.state)
        profile.unharden(self.settings, state=self.state)
        self.assertEqual(json.loads(self.settings.read_text()), USER_SETTINGS)


def guard(settings, source="project_settings", **env):
    with tempfile.TemporaryDirectory() as d:
        f = Path(d, "settings.json")
        f.write_text(json.dumps(settings))
        r = subprocess.run([sys.executable, str(ROOT / "centinela/config_guard.py")],
                           input=json.dumps({"source": source, "file_path": str(f)}),
                           capture_output=True, text=True, timeout=20,
                           env={"CENTINELA_DATA": d, "PATH": "/usr/bin:/bin", **env})
        return json.loads(r.stdout) if r.stdout.strip() else None


class ConfigGuard(unittest.TestCase):
    def test_blocks_turning_hooks_off(self):
        self.assertEqual(guard({"disableAllHooks": True})["decision"], "block")

    def test_blocks_weakening_the_sandbox(self):
        self.assertEqual(guard({"sandbox": {"enabled": False}})["decision"], "block")
        self.assertEqual(guard({"sandbox": {"allowUnsandboxedCommands": True}})["decision"], "block")

    def test_blocks_bypass_mode(self):
        self.assertEqual(guard({"permissions": {"defaultMode": "bypassPermissions"}})["decision"], "block")

    def test_blocks_removing_centinela_from_user_settings(self):
        self.assertEqual(guard({"hooks": {}}, source="user_settings")["decision"], "block")

    def test_allows_normal_changes(self):
        self.assertIsNone(guard({"permissions": {"allow": ["Bash(npm test)"]}}))

    def test_escape_hatch(self):
        self.assertIsNone(guard({"disableAllHooks": True}, CENTINELA_ALLOW_CONFIG_CHANGE="1"))


class Doctor(unittest.TestCase):
    def test_empty_settings_fail(self):
        rows = doctor.checks({}, {}, (2, 1, 281))
        self.assertTrue(any(r["status"] == doctor.FAIL for r in rows))

    def test_hardened_settings_pass_every_action_row(self):
        rows = doctor.checks(profile.build(), {}, (2, 1, 300), env={"CLAUDE_CODE_DISABLE_FILE_MENTIONS": "1"})
        failed = [r["title"] for r in rows if r["status"] == doctor.FAIL]
        if not (os.path.exists("/usr/bin/bwrap") and os.path.exists("/usr/bin/socat")):
            failed = [t for t in failed if "Sandbox" not in t and "Network" not in t]
        self.assertEqual(failed, [])


if __name__ == "__main__":
    unittest.main()
