import os
import sys
import tempfile
import unittest

TMP = tempfile.mkdtemp(prefix="veltrix-test-")
os.environ["VELTRIX_ETC"] = TMP + "/etc"
os.environ["VELTRIX_LOG"] = TMP + "/log"
os.environ["VELTRIX_RUN"] = TMP + "/run"
os.environ["VELTRIX_BACKUPS"] = TMP + "/etc/backups"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import config, db, ui  # noqa: E402


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(TMP, "config.json")
        self.cfg = config.Config(self.path)

    def test_defaults_and_roundtrip(self):
        self.cfg.set("domain", "vpn.example.com")
        self.cfg.set("ssh.port", 2222)
        self.cfg.save()
        again = config.Config(self.path).load()
        self.assertEqual(again.get("domain"), "vpn.example.com")
        self.assertEqual(again.get("ssh.port"), 2222)
        self.assertEqual(again.get("xray.protocols.vless_ws.path"), "/vlessws")

    def test_atomic_write_keeps_permissions(self):
        self.cfg.save()
        mode = os.stat(self.path).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_port_conflict_is_rejected(self):
        self.cfg.set("ssh.port", 10001)
        self.cfg.set("xray.protocols.vless_ws.enabled", True)
        self.cfg.set("xray.protocols.vless_ws.port", 10001)
        with self.assertRaises(ValueError):
            self.cfg.save()

    def test_bad_port_is_rejected(self):
        self.cfg.set("ssh.port", 70000)
        with self.assertRaises(ValueError):
            self.cfg.save()

    def test_unknown_key_and_defaults(self):
        self.assertEqual(self.cfg.get("missing.key", "fallback"), "fallback")
        self.assertEqual(self.cfg.get("web_server"), "nginx")


class DatabaseTest(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(TMP, f"db-{self._testMethodName}.sqlite")
        self.db = db.Database(self.path)

    def test_integrity_and_events(self):
        self.db.add_event("test", "action", "ok", "detail")
        rows = self.db.recent_events(5)
        self.assertEqual(rows[0]["action"], "action")
        ok, text = self.db.integrity()
        self.assertTrue(ok, text)

    def test_traffic_accumulates(self):
        self.db.add_traffic("2026010112", "system", "total", 10, 20)
        self.db.add_traffic("2026010112", "system", "total", 5, 5)
        self.assertEqual(self.db.traffic_total("2026010112", "2026010112"), 40)

    def test_settings_upsert(self):
        self.db.set_setting("k", "1")
        self.db.set_setting("k", "2")
        self.assertEqual(self.db.setting("k"), "2")

    def test_case_sensitive_usernames(self):
        now = 0
        for name in ("Deizzen", "deizzen"):
            self.db.execute(
                "INSERT INTO accounts(protocol, username, created, updated) VALUES(?,?,?,?)",
                ("ssh", name, now, now),
            )
        self.assertEqual(len(self.db.query("SELECT * FROM accounts")), 2)


class UiTest(unittest.TestCase):
    def test_bar_bounds(self):
        self.assertIn("100.0%", ui.strip_ansi(ui.bar(150)))
        self.assertIn("0.0%", ui.strip_ansi(ui.bar(-5)))

    def test_human_bytes(self):
        self.assertEqual(ui.human_bytes(0), "0 B")
        self.assertEqual(ui.human_bytes(1024 ** 3), "1.0 GB")

    def test_duration(self):
        self.assertEqual(ui.human_duration(90), "1m 30s")

    def test_truncate_respects_width(self):
        self.assertLessEqual(len(ui.truncate("x" * 50, 10)), 10)


if __name__ == "__main__":
    unittest.main()
