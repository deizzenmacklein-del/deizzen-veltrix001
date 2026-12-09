import json
import os
import sys
import tempfile
import time
import unittest

TMP = tempfile.mkdtemp(prefix="veltrix-centers-")
os.environ["VELTRIX_ETC"] = TMP + "/etc"
os.environ["VELTRIX_LOG"] = TMP + "/log"
os.environ["VELTRIX_RUN"] = TMP + "/run"
os.environ["VELTRIX_OPT"] = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.environ["VELTRIX_OPT"])

from administration import admins, packages, reseller  # noqa: E402
from administration import systeminfo  # noqa: E402
from automation import center as automation  # noqa: E402
from core import db, paths  # noqa: E402
from database import manager as db_manager  # noqa: E402
from api import server as api_server  # noqa: E402
from payloads import studio  # noqa: E402
from reports import summary  # noqa: E402
from templates import center as templates  # noqa: E402


def clean():
    db.reset()
    database = db.get_db()
    for table in ("accounts", "events", "settings", "admins", "login_history", "resellers",
                  "reseller_accounts", "packages", "api_keys", "payloads", "templates",
                  "automation_tasks", "proxies", "applications", "servers"):
        try:
            database.execute(f"DELETE FROM {table}")
        except Exception:
            pass
    paths.ensure_layout()


class PayloadTest(unittest.TestCase):
    def setUp(self):
        clean()

    def test_each_kind_is_generated(self):
        for kind in studio.KINDS:
            text = studio.generate(kind, host="vpn.example.com", path="/sshws")
            self.assertTrue(text.strip(), kind)

    def test_http_custom_payload(self):
        text = studio.generate("http_custom", host="vpn.example.com", path="/sshws")
        self.assertIn("GET /sshws HTTP/1.1", text)
        self.assertIn("Host: vpn.example.com", text)
        self.assertIn("Upgrade: websocket", text)

    def test_validation_catches_broken_input(self):
        self.assertTrue(studio.validate("hello"))
        self.assertTrue(studio.validate(""))
        self.assertEqual(studio.validate(studio.generate("apache", host="x.example.com")), [])

    def test_save_and_delete(self):
        ok, _ = studio.save("mine", "custom", "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        self.assertTrue(ok)
        self.assertIsNotNone(studio.get("mine"))
        studio.delete("mine")
        self.assertIsNone(studio.get("mine"))

    def test_test_blocks_foreign_hosts(self):
        result = studio.test("http_custom", studio.generate("http_custom", host="evil.example"),
                             "evil.example", 80)
        self.assertFalse(result["ok"])
        self.assertIn("not this server", result["detail"])


class AdminTest(unittest.TestCase):
    def setUp(self):
        clean()

    def test_password_rules_and_verify(self):
        self.assertTrue(admins.create("Deizzen", "1234")[0])
        self.assertTrue(admins.verify("Deizzen", "1234"))
        self.assertFalse(admins.verify("Deizzen", "4321"))

    def test_totp_roundtrip(self):
        secret = admins.new_totp_secret()
        self.assertTrue(admins.verify_totp(secret, admins.totp_code(secret)))
        self.assertFalse(admins.verify_totp(secret, "000000"))

    def test_last_owner_is_protected(self):
        admins.create("owner", "x", role="owner")
        self.assertFalse(admins.delete("owner")[0])


class ResellerTest(unittest.TestCase):
    def setUp(self):
        clean()

    def test_create_and_limit(self):
        self.assertTrue(reseller.create("partner", 1)[0])
        row = reseller.get("partner")
        self.assertIsNotNone(row)
        reseller.update("partner", 5)
        self.assertEqual(reseller.get("partner")["limit_accounts"], 5)
        self.assertTrue(reseller.delete(row["id"])[0])

    def test_assign_requires_an_account(self):
        reseller.create("partner", 1)
        row = reseller.get("partner")
        ok, message = reseller.assign(row["id"], "ssh", "NoSuchUser")
        self.assertFalse(ok)


class PackageTest(unittest.TestCase):
    def setUp(self):
        clean()

    def test_crud(self):
        ok, _ = packages.create("basic", 7, 1, 10, ("ssh", "vless"))
        self.assertTrue(ok)
        self.assertEqual(packages.get("basic")["days"], 7)
        packages.update("basic", days=30)
        self.assertEqual(packages.get("basic")["days"], 30)
        self.assertEqual(packages.all_packages()[0]["protocol_list"], ["ssh", "vless"])
        self.assertTrue(packages.delete("basic")[0])

    def test_bad_protocol_rejected(self):
        self.assertFalse(packages.create("x", protocols=("vpn",))[0])


class TemplateTest(unittest.TestCase):
    def setUp(self):
        clean()

    def test_versions(self):
        templates.save("nginx", "site.conf", "a")
        templates.save("nginx", "site.conf", "b")
        self.assertEqual(templates.versions("nginx", "site.conf"), [2, 1])
        self.assertEqual(templates.get("nginx", "site.conf", 1), "a")
        self.assertEqual(templates.get("nginx", "site.conf"), "b")
        self.assertIn("+b", "".join(templates.diff("nginx", "site.conf", 1, 2)))

    def test_export_import(self):
        templates.save("ssh", "banner", "hello")
        path = TMP + "/tpl.json"
        self.assertTrue(templates.export_all(path)[0])
        templates.delete("ssh", "banner")
        self.assertTrue(templates.import_all(path)[0])
        self.assertIsNotNone(templates.get("ssh", "banner"))


class IdentityTest(unittest.TestCase):
    def setUp(self):
        clean()

    def test_system_id_is_stable(self):
        self.assertEqual(systeminfo.system_id(), systeminfo.system_id())
        self.assertEqual(len(systeminfo.system_id()), 16)

    def test_license_checksum_and_system(self):
        body = {"system_id": "WRONG", "expiry": int(time.time()) + 86400, "note": "test"}
        body["sha256"] = __import__("hashlib").sha256(
            json.dumps({k: v for k, v in body.items()}, sort_keys=True).encode()).hexdigest()
        path = TMP + "/license.json"
        with open(path, "w") as handle:
            json.dump(body, handle)
        ok, message = systeminfo.activate_license(path)
        self.assertFalse(ok)
        self.assertIn("license is for", message)

    def test_maintenance_page(self):
        ok, _ = systeminfo.set_maintenance(True, "back soon")
        self.assertTrue(ok)
        self.assertTrue(systeminfo.maintenance_mode())
        systeminfo.set_maintenance(False)
        self.assertFalse(systeminfo.maintenance_mode())


class ApiTest(unittest.TestCase):
    def setUp(self):
        clean()

    def test_key_and_endpoints(self):
        ok, token = api_server.create_key("phone")
        self.assertTrue(ok)
        code, body = api_server._payload("/api/v1/health")
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])
        code, body = api_server._payload("/api/v1/accounts")
        self.assertEqual(code, 200)
        self.assertIn("accounts", body)
        code, _ = api_server._payload("/nope")
        self.assertEqual(code, 404)
        self.assertFalse(api_server._authorised("wrong"))
        self.assertEqual(len(api_server.all_keys()), 1)

    def test_revoke(self):
        api_server.create_key("phone")
        key = api_server.all_keys()[0]
        api_server.revoke(int(key["id"]))
        self.assertEqual(api_server.all_keys()[0]["active"], 0)


class AutomationTest(unittest.TestCase):
    def setUp(self):
        clean()

    def test_traffic_task_runs(self):
        ok, message = automation.run_task("traffic", notify=False)
        self.assertTrue(ok, message)
        rows = automation.status()
        self.assertTrue(any(row["last_run"] for row in rows))

    def test_unknown_task(self):
        self.assertFalse(automation.run_task("nope")[0])


class ReportTest(unittest.TestCase):
    def setUp(self):
        clean()

    def test_sections_and_export(self):
        for name in summary.SECTIONS:
            title, headers, rows = summary.section(name)
            self.assertTrue(title)
            self.assertTrue(headers)
        path = summary.export_all()
        self.assertTrue(os.path.exists(path))
        self.assertTrue(path.endswith(".json"))


class DatabaseTest(unittest.TestCase):
    def test_status_without_engine(self):
        rows = db_manager.status()
        self.assertTrue(rows)
        self.assertIn("engine", rows[0])

    def test_bad_names(self):
        self.assertFalse(db_manager.create_database("bad name;", "mysql")[0])
        self.assertFalse(db_manager.create_user("x", "y", "mysql")[0])


if __name__ == "__main__":
    unittest.main()
