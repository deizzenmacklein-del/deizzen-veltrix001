import asyncio
import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from protocols import wsbridge  # noqa: E402

SSH_BANNER = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class FrameTest(unittest.TestCase):
    def test_accept_key_matches_rfc6455(self):
        self.assertEqual(wsbridge.accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
                         "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

    def test_frame_roundtrip(self):
        for size in (0, 5, 125, 126, 1000, 65535, 65536, 200000):
            payload = bytes((i % 256) for i in range(size))
            frame = wsbridge.build_frame(wsbridge.OP_BIN, payload)
            buf = bytearray(frame)
            opcode, data, fin = asyncio.run(wsbridge.read_frame(_Reader(buf), bytearray()))
            self.assertEqual(opcode, wsbridge.OP_BIN)
            self.assertEqual(data, payload)
            self.assertTrue(fin)

    def test_masked_frame_is_unmasked(self):
        mask = b"\x01\x02\x03\x04"
        payload = b"SSH-2.0-test"
        masked = wsbridge.mask_payload(payload, mask)
        frame = bytes([0x82, 0x80 | len(payload)]) + mask + masked
        opcode, data, _ = asyncio.run(wsbridge.read_frame(_Reader(bytearray(frame)), bytearray()))
        self.assertEqual(data, payload)


class _Reader:
    """A tiny StreamReader stand-in for frame tests."""

    def __init__(self, data: bytearray):
        self.data = data

    async def read(self, n):
        chunk = bytes(self.data[:n])
        del self.data[:n]
        return chunk


class _BannerServer:
    """A real TCP server that speaks the SSH greeting and echoes bytes."""

    def __init__(self):
        self.port = free_port()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", self.port))
        self.sock.listen(5)
        self.stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                conn.sendall(SSH_BANNER)
                while True:
                    data = conn.recv(1024)
                    if not data:
                        break
                    conn.sendall(data.upper())
            except OSError:
                pass
            finally:
                conn.close()

    def close(self):
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass


class BridgeTest(unittest.TestCase):
    def setUp(self):
        self.banner = _BannerServer()
        self.port = free_port()
        self.path = "/sshws"
        self.loop = asyncio.new_event_loop()
        self.server = self.loop.run_until_complete(
            asyncio.start_server(
                lambda r, w: wsbridge._handle(r, w, "127.0.0.1", self.banner.port,
                                              self.path, ""),
                "127.0.0.1", self.port))
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        time.sleep(0.3)

    def tearDown(self):
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.server.close()
        time.sleep(0.1)
        self.loop.close()
        self.banner.close()

    def test_probe_sees_the_backend_banner(self):
        result = wsbridge.probe("127.0.0.1", self.port, self.path)
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["banner"].startswith("SSH-"))
        self.assertTrue(result["accept_ok"])

    def test_wrong_path_is_rejected(self):
        result = wsbridge.probe("127.0.0.1", self.port, "/other")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 404)

    def test_data_travels_both_ways(self):
        # Send a WebSocket text frame after the handshake and expect the echo.
        key = "dGhlIHNhbXBsZSBub25jZQ=="
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        sock.sendall(
            f"GET {self.path} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n".encode())
        while b"\r\n\r\n" not in sock.recv(4096):
            pass
        mask = b"\x00\x00\x00\x00"
        payload = b"hello"
        sock.sendall(bytes([0x81, 0x80 | len(payload)]) + mask + payload)
        sock.settimeout(5)
        data = b""
        deadline = time.time() + 5
        while time.time() < deadline and b"HELLO" not in data.upper():
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        sock.close()
        self.assertIn(b"HELLO", data.upper())


if __name__ == "__main__":
    unittest.main()
