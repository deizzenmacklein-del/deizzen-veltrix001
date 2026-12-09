import os
import sys
import tempfile
import time
import unittest

TMP = tempfile.mkdtemp(prefix="veltrix-card-")
os.environ["VELTRIX_ETC"] = TMP + "/etc"
os.environ["VELTRIX_LOG"] = TMP + "/log"
os.environ["VELTRIX_RUN"] = TMP + "/run"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from accounts.manager import Manager, http_payload  # noqa: E402
from accounts.store import AccountStore  # noqa: E402
from core import config, db, paths  # noqa: E402
from ssh import message  # noqa: E402


class CardTest(unittest.TestCase):
    def setUp(self):
        db.reset()
        self.store = AccountStore()
        for table in ("accounts", "settings"):
            self.store.db.execute(f"DELETE FROM {table}")
        paths.ensure_layout()
        cfg = config.load(force=True)
        cfg.set("domain", "godslove.ispbandit.net")
        cfg.set("ssh_ws.enabled", True)
        cfg.set("ssh_ws.path", "/sshws")
        cfg.set("ssh_ws.public_port", 80)
        cfg.save()
        self.manager = Manager(self.store, cfg)
        self.expiry = int(time.time()) + 30 * 86400

    def test_ssh_card_matches_the_requested_layout(self):
        account = self.store.create("ssh", "Deizzen", secret="1234", expiry=self.expiry)
        card = "\n".join(self.manager.ssh_card(account, show_prompt={
            "username": "Deizzen", "password": "1234", "days": 30, "quota": 0}))
        for expected in (
            "SSH  Account",
            "Username : Deizzen",
            "Password : 1234",
            "Expired (days): 30",
            "Bandwidth quota (GB, lifetime; 0 = unlimited): 0",
            "Creating this protocol only; no other protocol will be added.",
            "Expired On :",
            "Bandwidth quota : Unlimited",
            "IP Address :",
            "Host :",
            "SSH-WS : 80",
            "Payload (copy into HTTP Custom) :",
            "GET /sshws HTTP/1.1[crlf]Host:",
            "Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]",
        ):
            self.assertIn(expected, card)

    def test_host_never_uses_an_ip_as_a_domain(self):
        cfg = config.load()
        cfg.set("domain", "")
        cfg.save()
        account = self.store.create("ssh", "NoDomain", secret="x", expiry=self.expiry)
        card = "\n".join(Manager(self.store, cfg).ssh_card(account))
        self.assertIn("no domain configured", card)

    def test_payload_uses_the_real_path(self):
        self.assertEqual(
            http_payload("vpn.example.com", "/sshws"),
            "GET /sshws HTTP/1.1[crlf]Host: vpn.example.com[crlf]"
            "Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]")

    def test_protocol_card_has_link_and_client_config(self):
        account = self.store.create("vless", "Deizzen", uuid="11111111-2222-3333-4444-555555555555",
                                    expiry=self.expiry)
        card = "\n".join(self.manager.protocol_card(account))
        self.assertIn("VLESS ACCOUNT", card)
        self.assertIn("vless://11111111-2222-3333-4444-555555555555@godslove.ispbandit.net:80",
                      card)
        self.assertIn("CLIENT CONFIGURATION:", card)
        self.assertIn('"protocol": "vless"', card)

    def test_quota_text(self):
        account = self.store.create("ssh", "QuotaUser", secret="x", quota=100,
                                    expiry=self.expiry)
        card = "\n".join(self.manager.ssh_card(account))
        self.assertIn("Bandwidth quota : 100 GB", card)


class MessageTest(unittest.TestCase):
    def test_placeholders_are_filled(self):
        text = message.render("Hello {user} from {hostname}", {"user": "Deizzen"})
        self.assertIn("Deizzen", text)
        self.assertNotIn("{hostname}", text)

    def test_default_message_exists(self):
        self.assertIn("DEIZZEN VELTRIX", message.DEFAULT_MESSAGE)


if __name__ == "__main__":
    unittest.main()
