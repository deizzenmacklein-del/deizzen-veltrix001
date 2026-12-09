import base64
import json
import os
import sys
import unittest
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from protocols import links  # noqa: E402

UUID = "11111111-2222-3333-4444-555555555555"
HOST = "vpn.example.com"


class VlessTest(unittest.TestCase):
    def test_link_has_real_values(self):
        link = links.vless_link(UUID, HOST, 443, "Deizzen", path="/vlessws", sni=HOST)
        parsed = urlparse(link)
        self.assertEqual(parsed.scheme, "vless")
        self.assertEqual(parsed.username, UUID)
        self.assertEqual(parsed.hostname, HOST)
        self.assertEqual(parsed.port, 443)
        query = parse_qs(parsed.query)
        self.assertEqual(query["type"], ["ws"])
        self.assertEqual(query["security"], ["tls"])
        self.assertEqual(query["sni"], [HOST])
        self.assertEqual(query["path"], ["/vlessws"])

    def test_plain_link_has_no_tls(self):
        link = links.vless_link(UUID, "1.2.3.4", 8080, tls=False)
        self.assertIn("security=none", link)
        self.assertNotIn("sni=", link)

    def test_grpc(self):
        link = links.vless_link(UUID, HOST, 443, transport="grpc", service_name="veltrix")
        self.assertIn("type=grpc", link)
        self.assertIn("serviceName=veltrix", link)


class VmessTest(unittest.TestCase):
    def test_payload(self):
        link = links.vmess_link(UUID, HOST, 443, "Deizzen", path="/vmessws")
        self.assertTrue(link.startswith("vmess://"))
        payload = json.loads(base64.b64decode(link[8:]))
        self.assertEqual(payload["add"], HOST)
        self.assertEqual(payload["port"], "443")
        self.assertEqual(payload["id"], UUID)
        self.assertEqual(payload["net"], "ws")
        self.assertEqual(payload["path"], "/vmessws")
        self.assertEqual(payload["tls"], "tls")


class TrojanTest(unittest.TestCase):
    def test_password_is_encoded(self):
        link = links.trojan_link("p@ss word", HOST, 443, "Deizzen", path="/trojanws")
        self.assertIn("p%40ss%20word", link)
        query = parse_qs(urlparse(link).query)
        self.assertEqual(query["path"], ["/trojanws"])


class ShadowsocksTest(unittest.TestCase):
    def test_userinfo_is_base64(self):
        link = links.shadowsocks_link("2022-blake3-aes-128-gcm", "abc=", HOST, 10005, "Deizzen")
        userinfo = link[len("ss://"):].split("@")[0]
        self.assertEqual(base64.urlsafe_b64decode(userinfo + "==").decode(),
                         "2022-blake3-aes-128-gcm:abc=")


class ClientConfigTest(unittest.TestCase):
    def test_vless_config(self):
        cfg = links.client_config("vless", HOST, 443, uuid=UUID, path="/vlessws", sni=HOST)
        outbound = cfg["outbounds"][0]
        self.assertEqual(outbound["protocol"], "vless")
        self.assertEqual(outbound["settings"]["vnext"][0]["address"], HOST)
        self.assertEqual(outbound["streamSettings"]["wsSettings"]["path"], "/vlessws")
        self.assertEqual(cfg["inbounds"][0]["port"], 10808)

    def test_shadowsocks_config_has_no_stream(self):
        cfg = links.client_config("shadowsocks", HOST, 10005, password="k",
                                  method="2022-blake3-aes-128-gcm")
        self.assertNotIn("streamSettings", cfg["outbounds"][0])

    def test_bad_protocol(self):
        with self.assertRaises(ValueError):
            links.client_config("ssh", HOST, 22)

    def test_missing_values(self):
        with self.assertRaises(ValueError):
            links.vless_link("", HOST, 443)
        with self.assertRaises(ValueError):
            links.trojan_link("", HOST, 443)


class PayloadTest(unittest.TestCase):
    def test_http_custom_payload(self):
        from accounts.manager import http_payload

        payload = http_payload(HOST, "/sshws")
        self.assertEqual(
            payload,
            "GET /sshws HTTP/1.1[crlf]Host: vpn.example.com[crlf]"
            "Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]")


if __name__ == "__main__":
    unittest.main()
