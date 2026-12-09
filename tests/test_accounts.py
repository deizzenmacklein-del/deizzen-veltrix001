import os
import sys
import tempfile
import time
import unittest

TMP = tempfile.mkdtemp(prefix="veltrix-acc-")
os.environ["VELTRIX_ETC"] = TMP + "/etc"
os.environ["VELTRIX_LOG"] = TMP + "/log"
os.environ["VELTRIX_RUN"] = TMP + "/run"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from accounts.store import (AccountError, AccountStore, validate_expiry,  # noqa: E402
                            validate_password, validate_username)
from core import db  # noqa: E402


class StoreTest(unittest.TestCase):
    def setUp(self):
        db.reset()
        self.store = AccountStore()
        for table in ("accounts", "traffic", "events", "domains", "settings"):
            self.store.db.execute(f"DELETE FROM {table}")
        self.expiry = int(time.time()) + 86400 * 30

    def test_create_read_delete(self):
        account = self.store.create("ssh", "Deizzen", secret="1234", expiry=self.expiry)
        self.assertEqual(account.username, "Deizzen")
        self.assertEqual(account.expiry_text[:2], time.strftime("%Y", time.localtime(self.expiry))[:2])
        self.assertIsNotNone(self.store.get("ssh", "Deizzen"))
        self.assertEqual(self.store.count("ssh"), 1)
        self.store.delete(account)
        self.assertIsNone(self.store.get("ssh", "Deizzen"))

    def test_case_sensitive_and_separate_protocols(self):
        self.store.create("ssh", "Deizzen", secret="a")
        self.store.create("vless", "Deizzen", uuid="u-1")
        self.store.create("ssh", "deizzen", secret="b")
        self.assertEqual(len(self.store.all("ssh")), 2)
        self.assertEqual(len(self.store.all("vless")), 1)

    def test_duplicate_is_rejected(self):
        self.store.create("trojan", "Veltrix01", secret="x")
        with self.assertRaises(AccountError):
            self.store.create("trojan", "Veltrix01", secret="y")

    def test_lifecycle(self):
        account = self.store.create("vmess", "Veltrix01", uuid="uuid-1", expiry=self.expiry)
        original = account.expiry
        self.store.renew(account, int(time.time()) + 86400 * 90)
        self.assertGreater(self.store.get("vmess", "Veltrix01").expiry, original)
        self.store.set_status(account, "disabled")
        self.assertEqual(self.store.get("vmess", "Veltrix01").status, "disabled")
        self.assertEqual(self.store.count("vmess"), 0)
        self.store.update(account, secret="new-secret")
        self.assertEqual(self.store.get("vmess", "Veltrix01").secret, "new-secret")

    def test_expiry_queries(self):
        self.store.create("ssh", "OldUser", expiry=int(time.time()) - 10)
        self.store.create("ssh", "SoonUser", expiry=int(time.time()) + 86400)
        self.assertEqual([a.username for a in self.store.expired()], ["OldUser"])
        self.assertEqual([a.username for a in self.store.expiring_soon(3)], ["SoonUser"])

    def test_search(self):
        self.store.create("ssh", "Finder", note="monthly plan")
        self.assertEqual(len(self.store.search("Finder")), 1)
        self.assertEqual(len(self.store.search("monthly")), 1)

    def test_quota(self):
        account = self.store.create("shadowsocks", "Quota", secret="s", quota=5)
        self.assertEqual(account.quota, 5)
        self.store.update(account, quota=10)
        self.assertEqual(self.store.get("shadowsocks", "Quota").quota, 10)

    def test_stats(self):
        self.store.create("ssh", "A1")
        self.store.create("ssh", "A2")
        self.store.set_status(self.store.get("ssh", "A2"), "disabled")
        stats = self.store.stats()
        self.assertEqual(stats["ssh"]["active"], 1)
        self.assertEqual(stats["ssh"]["disabled"], 1)


class ValidationTest(unittest.TestCase):
    def test_uppercase_usernames_are_valid(self):
        for name in ("Deizzen", "DEIZZEN", "DeizzenVeltrix", "Veltrix01", "deizzen"):
            self.assertEqual(validate_username("ssh", name), name)

    def test_bad_usernames(self):
        for name in ("", "-bad", ".bad", "has space", "has/slash", "a" * 40):
            with self.assertRaises(AccountError):
                validate_username("ssh", name)

    def test_reserved_names(self):
        for name in ("root", "Admin", "nobody"):
            with self.assertRaises(AccountError):
                validate_username("ssh", name)

    def test_password_rules_are_simple(self):
        for password in ("1234", "a b c", "p@ss!word", "UPPER", "\t tab"):
            self.assertEqual(validate_password(password), password)
        with self.assertRaises(AccountError):
            validate_password("")

    def test_expiry_validation(self):
        self.assertEqual(validate_expiry(0), 0)
        self.assertEqual(validate_expiry(None), 0)
        with self.assertRaises(AccountError):
            validate_expiry(-5)
        with self.assertRaises(AccountError):
            validate_expiry("soon")


if __name__ == "__main__":
    unittest.main()
