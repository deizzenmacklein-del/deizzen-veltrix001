"""SSH over WebSocket bridge (RFC 6455).

The bridge accepts a WebSocket on a loopback port and forwards the raw byte
stream to SSH. It also contains the client-side probe that the diagnostics
menu uses to prove the handshake and the backend forwarding work.

Run it with:  python3 -m protocols.wsbridge --listen 127.0.0.1:10015
"""

import argparse
import asyncio
import base64
import hashlib
import json
import logging
import random
import socket
import struct
import sys
import time

from core import paths, service
from core.log import audit
from core.run import run

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
OP_CONT, OP_TEXT, OP_BIN, OP_CLOSE, OP_PING, OP_PONG = 0x0, 0x1, 0x2, 0x8, 0x9, 0xA
MAX_PAYLOAD = 16 * 1024 * 1024
UNIT = paths.WS_UNIT

log = logging.getLogger("veltrix.wsbridge")


# -- protocol helpers -------------------------------------------------------

def accept_key(key: str) -> str:
    digest = hashlib.sha1((key + GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def build_frame(opcode: int, payload: bytes) -> bytes:
    header = bytes([0x80 | opcode])
    n = len(payload)
    if n < 126:
        header += bytes([n])
    elif n < 65536:
        header += bytes([126]) + struct.pack("!H", n)
    else:
        header += bytes([127]) + struct.pack("!Q", n)
    return header + payload


def mask_payload(payload: bytes, mask: bytes) -> bytes:
    return bytes(b ^ mask[i & 3] for i, b in enumerate(payload))


async def _read_exact(reader: asyncio.StreamReader, buf: bytearray, n: int):
    while len(buf) < n:
        chunk = await reader.read(65536)
        if not chunk:
            return None
        buf.extend(chunk)
    out = bytes(buf[:n])
    del buf[:n]
    return out


async def read_frame(reader: asyncio.StreamReader, buf: bytearray):
    head = await _read_exact(reader, buf, 2)
    if head is None:
        return None
    fin = bool(head[0] & 0x80)
    opcode = head[0] & 0x0F
    masked = bool(head[1] & 0x80)
    length = head[1] & 0x7F
    if length == 126:
        ext = await _read_exact(reader, buf, 2)
        if ext is None:
            return None
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = await _read_exact(reader, buf, 8)
        if ext is None:
            return None
        length = struct.unpack("!Q", ext)[0]
    if length > MAX_PAYLOAD:
        log.warning("frame too large: %d bytes", length)
        return None
    mask = b"\x00\x00\x00\x00"
    if masked:
        mask = await _read_exact(reader, buf, 4)
        if mask is None:
            return None
    payload = await _read_exact(reader, buf, length)
    if payload is None:
        return None
    if masked and payload:
        payload = mask_payload(payload, mask)
    return opcode, payload, fin


def _request(head: bytes) -> tuple[str, str, dict]:
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split() if lines else []
    method = parts[0] if parts else ""
    path = parts[1] if len(parts) > 1 else ""
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
    return method, path, headers


async def handshake(reader, writer, allowed_path: str = "", extra_headers: str = ""):
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = await reader.read(4096)
        if not chunk:
            return None
        data.extend(chunk)
        if len(data) > 32768:
            return None
    head, rest = bytes(data).split(b"\r\n\r\n", 1)
    method, path, headers = _request(head)

    if method != "GET":
        writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
        await writer.drain()
        return None
    if allowed_path and path.split("?")[0].rstrip("/") != allowed_path.rstrip("/"):
        writer.write(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")
        await writer.drain()
        return None
    upgrade = headers.get("upgrade", "").lower()
    if upgrade != "websocket" or "upgrade" not in headers.get("connection", "").lower():
        writer.write(b"HTTP/1.1 426 Upgrade Required\r\nConnection: close\r\n\r\n")
        await writer.drain()
        return None
    key = headers.get("sec-websocket-key")
    if not key:
        writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
        await writer.drain()
        return None

    response = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept_key(key)}\r\n"
    )
    if extra_headers:
        response += extra_headers
    response += "\r\n"
    writer.write(response.encode("ascii"))
    await writer.drain()
    return bytearray(rest)


async def _client_to_tcp(client_reader, client_writer, tcp_writer, buf):
    try:
        while True:
            frame = await read_frame(client_reader, buf)
            if frame is None:
                break
            opcode, payload, _fin = frame
            if opcode == OP_CLOSE:
                break
            if opcode == OP_PING:
                client_writer.write(build_frame(OP_PONG, payload))
                await client_writer.drain()
                continue
            if opcode == OP_PONG:
                continue
            if payload:
                tcp_writer.write(payload)
                await tcp_writer.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            if not tcp_writer.is_closing():
                tcp_writer.close()
        except RuntimeError:
            pass


async def _tcp_to_client(tcp_reader, client_writer):
    try:
        while True:
            chunk = await tcp_reader.read(65536)
            if not chunk:
                break
            client_writer.write(build_frame(OP_BIN, chunk))
            await client_writer.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            if not client_writer.is_closing():
                client_writer.close()
        except RuntimeError:
            pass


async def _handle(reader, writer, host, port, path, headers):
    peer = writer.get_extra_info("peername")
    try:
        buf = await asyncio.wait_for(handshake(reader, writer, path, headers), timeout=15)
        if buf is None:
            writer.close()
            return
        tcp_reader, tcp_writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=10
        )
        log.info("bridge %s -> %s:%d", peer, host, port)
        await asyncio.gather(
            _client_to_tcp(reader, writer, tcp_writer, buf),
            _tcp_to_client(tcp_reader, writer),
            return_exceptions=True,
        )
    except asyncio.TimeoutError:
        log.warning("timeout for %s", peer)
        writer.close()
    except OSError as exc:
        log.warning("bridge error for %s: %s", peer, exc)
        writer.close()


async def serve(listen: str, port: int, target_host: str, target_port: int,
                path: str = "", headers: str = ""):
    server = await asyncio.start_server(
        lambda r, w: _handle(r, w, target_host, target_port, path, headers),
        listen, port,
    )
    log.info("ws bridge on %s:%d -> %s:%d path=%s", listen, port, target_host, target_port, path or "/")
    async with server:
        await server.serve_forever()


# -- client probe -----------------------------------------------------------

def probe(host: str, port: int, path: str = "/", handshake_only: bool = False) -> dict:
    """Open a real WebSocket and read the first backend bytes.

    Returns a dict with ok, status, accept_ok, banner and error.
    """
    result = {"ok": False, "status": 0, "accept_ok": False, "banner": "", "error": "", "ms": 0}
    started = time.time()
    key = base64.b64encode(bytes(random.getrandbits(8) for _ in range(16))).decode()
    request = (
        f"GET {path or '/'} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=8)
        sock.sendall(request)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        if lines:
            parts = lines[0].split()
            result["status"] = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers[name.strip().lower()] = value.strip()
        result["accept_ok"] = headers.get("sec-websocket-accept") == accept_key(key)
        if result["status"] != 101 or not result["accept_ok"]:
            result["error"] = f"handshake failed (status {result['status']})"
            return result
        if handshake_only:
            result["ok"] = True
            return result

        # Read one frame: the backend should speak first (SSH identification).
        buf = bytearray(rest)
        deadline = time.time() + 8

        def recv_more() -> bool:
            remaining = deadline - time.time()
            if remaining <= 0:
                return False
            sock.settimeout(remaining)
            try:
                chunk = sock.recv(4096)
            except OSError:
                return False
            if not chunk:
                return False
            buf.extend(chunk)
            return True

        frame = None
        while time.time() < deadline:
            if len(buf) >= 2:
                length = buf[1] & 0x7F
                header_len = 2
                if length == 126:
                    header_len = 4
                    if len(buf) >= 4:
                        length = struct.unpack("!H", bytes(buf[2:4]))[0]
                elif length == 127:
                    header_len = 10
                    if len(buf) >= 10:
                        length = struct.unpack("!Q", bytes(buf[2:10]))[0]
                if len(buf) >= header_len + length and length != 126 and length != 127:
                    opcode = buf[0] & 0x0F
                    payload = bytes(buf[header_len:header_len + length])
                    if opcode in (OP_BIN, OP_TEXT) and payload:
                        frame = payload
                        break
            if not recv_more():
                break

        if frame:
            result["banner"] = frame.decode("latin-1", "replace").strip()[:120]
            result["ok"] = result["banner"].startswith("SSH-")
            if not result["ok"]:
                result["error"] = "The backend did not send an SSH banner."
        else:
            result["error"] = "No SSH banner arrived through the bridge."
    except OSError as exc:
        result["error"] = str(exc)
    finally:
        if sock is not None:
            try:
                sock.sendall(build_frame(OP_CLOSE, b""))
            except OSError:
                pass
            sock.close()
        result["ms"] = int((time.time() - started) * 1000)
    return result


# -- service management -----------------------------------------------------

def unit_content(config: dict, python: str, module_dir: str) -> str:
    ws = config.get("ssh_ws", {})
    listen = ws.get("listen", "127.0.0.1")
    port = ws.get("port", 10015)
    path = ws.get("path", "/sshws")
    target_host = ws.get("target_host", "127.0.0.1")
    target_port = ws.get("target_port", config.get("ssh", {}).get("port", 22))
    return (
        "[Unit]\n"
        "Description=DEIZZEN VELTRIX SSH over WebSocket bridge\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"WorkingDirectory={module_dir}\n"
        f"ExecStart={python} {module_dir}/veltrix.py wsbridge --listen {listen}:{port} "
        f"--target {target_host}:{target_port} --path {path}\n"
        "Restart=always\n"
        "RestartSec=3\n"
        "User=root\n"
        "NoNewPrivileges=yes\n"
        "PrivateTmp=yes\n"
        "Environment=PYTHONUNBUFFERED=1\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def service_status(config: dict | None = None) -> dict:
    from core import config as config_module

    config = config or config_module.load()
    if not config.get("ssh_ws.enabled", True):
        return {"state": "NOT CONFIGURED", "detail": "ssh_ws.enabled is false"}
    port = int(config.get("ssh_ws.port", 10015))
    return service.health(UNIT, port)


def install_service(config: dict, module_dir: str) -> tuple[bool, str]:
    import os

    python = sys.executable or "/usr/bin/python3"
    try:
        service.write_unit(UNIT, unit_content(config, python, module_dir))
    except OSError as exc:
        return False, f"Cannot write the unit: {exc}"
    service.control(UNIT, "enable")
    result = service.control(UNIT, "restart")
    if not result.ok:
        return False, (result.err or result.out).strip() or "The bridge did not start."
    port = int(config.get("ssh_ws.port", 10015))
    from core.run import wait_until
    from core.service import port_listening

    if not wait_until(lambda: port_listening(port), 8):
        return False, f"The bridge did not open port {port}."
    audit("wsbridge", "install_service", "ok", f"port {port}")
    return True, f"The bridge listens on 127.0.0.1:{port}."


def restart_service() -> tuple[bool, str]:
    result = service.control(UNIT, "restart")
    return result.ok, "Bridge restarted." if result.ok else (result.err or "").strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="veltrix wsbridge")
    parser.add_argument("--listen", default="127.0.0.1:10015")
    parser.add_argument("--target", default="127.0.0.1:22")
    parser.add_argument("--path", default="")
    parser.add_argument("--headers", default="")
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--self-test", help="host:port to probe instead of serving")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stderr,
    )
    if args.self_test:
        host, _, port = args.self_test.partition(":")
        data = probe(host or "127.0.0.1", int(port or 10015), args.path)
        print(json.dumps(data, indent=2))
        return 0 if data["ok"] else 1

    listen_host, _, listen_port = args.listen.rpartition(":")
    target_host, _, target_port = args.target.rpartition(":")
    try:
        asyncio.run(serve(listen_host or "127.0.0.1", int(listen_port),
                          target_host or "127.0.0.1", int(target_port), args.path, args.headers))
    except KeyboardInterrupt:
        return 0
    return 0
