"""Diagnostics: real tests that prove the pieces work.

The protocol test starts a second Xray process as a client on a random local
port and sends a real HTTP request through it. When it passes, the inbound,
the transport and the outbound all work.
"""

import json
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from accounts.store import AccountStore
from core import config as config_module
from core import paths, service, ui
from core.db import get_db
from monitoring import metrics
from protocols import links, wsbridge, xray
from ssh import dropbear, stunnel
from ssh import sessions as ssh_sessions
from core.run import run, which


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def ssh_banner_test(host: str = "127.0.0.1", port: int | None = None) -> dict:
    """Open a TCP connection to sshd and read its identification string."""
    cfg = config_module.load()
    port = int(port or cfg.get("ssh.port", 22))
    result = {"ok": False, "banner": "", "detail": ""}
    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            data = sock.recv(255).decode("latin-1", "replace").strip()
        result["banner"] = data
        result["ok"] = data.startswith("SSH-")
        result["detail"] = (f"sshd answered on port {port}" if result["ok"]
                            else f"unexpected answer: {data[:60]}")
    except OSError as exc:
        result["detail"] = f"cannot connect to port {port}: {exc}"
    return result


def ws_handshake_test() -> dict:
    cfg = config_module.load()
    if not cfg.get("ssh_ws.enabled", True):
        return {"ok": False, "detail": "The WebSocket bridge is switched off."}
    port = int(cfg.get("ssh_ws.port", 10015))
    path = cfg.get("ssh_ws.path", "/sshws")
    result = wsbridge.probe("127.0.0.1", port, path)
    if result["ok"]:
        result["detail"] = (f"handshake ok, SSH banner received in {result['ms']} ms: "
                            f"{result['banner'][:40]}")
    else:
        result["detail"] = result.get("error") or "the probe failed"
    return result


def http_payload_test(host: str, path: str = "/", port: int = 80) -> dict:
    """Send the generated HTTP Custom payload as a raw request."""
    payload = __import__("accounts.manager", fromlist=["manager"]).http_payload(host, path)
    request = payload.replace("[crlf]", "\r\n")
    if "Sec-WebSocket-Key" not in request:
        import base64
        import random

        key = base64.b64encode(bytes(random.getrandbits(8) for _ in range(16))).decode()
        request = request.replace(
            "\r\n\r\n", f"\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
    out = {"ok": False, "detail": "", "payload": payload, "status": 0}
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            sock.sendall(request.encode("ascii"))
            data = sock.recv(4096).decode("latin-1", "replace")
        first = data.split("\r\n", 1)[0]
        out["status"] = int(first.split()[1]) if len(first.split()) > 1 else 0
        out["ok"] = out["status"] in (101, 200)
        out["detail"] = f"{first} (port {port}{path})"
    except OSError as exc:
        out["detail"] = str(exc)
    return out


def protocol_loopback_test(protocol: str, username: str = "") -> dict:
    """Send real traffic through one protocol with a local Xray client."""
    result = {"ok": False, "detail": "", "protocol": protocol, "bytes": 0}
    if not xray.installed():
        result["detail"] = "Xray is not installed."
        return result
    store = AccountStore()
    accounts = [a for a in store.all(protocol) if a.status == "active"]
    if username:
        accounts = [a for a in accounts if a.username == username]
    if not accounts:
        result["detail"] = f"No active {protocol} account to test with."
        return result
    account = accounts[0]
    cfg = config_module.load()
    key = {"vless": "vless_ws", "vmess": "vmess_ws", "trojan": "trojan_ws",
           "shadowsocks": "shadowsocks"}.get(protocol, protocol)
    settings = cfg.protocols().get(key, {}) or {}
    if not settings.get("enabled"):
        result["detail"] = f"{protocol} is switched off."
        return result
    inbound_port = int(settings.get("port", 0))
    path = settings.get("path", "/")
    socks_port = _free_port()
    client = links.client_config(
        protocol, "127.0.0.1", inbound_port,
        uuid=account.uuid, password=account.secret, path=path, sni="", tls=False,
        method=settings.get("method", "2022-blake3-aes-128-gcm"))
    client["inbounds"] = [{"tag": "socks", "listen": "127.0.0.1", "port": socks_port,
                           "protocol": "socks", "settings": {"udp": False}}]
    tmp = Path(tempfile.mkdtemp(prefix="veltrix-test-"))
    config_file = tmp / "client.json"
    config_file.write_text(json.dumps(client, indent=2))
    process = None
    try:
        process = subprocess.Popen(
            [xray.binary(), "run", "-c", str(config_file)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", socks_port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.2)
        if not which("curl"):
            result["detail"] = "curl is not installed, so traffic was not tested."
            return result
        curl = run(["curl", "-sS", "--max-time", "15", "-o", "/dev/null",
                    "-w", "%{http_code} %{size_download}",
                    "--socks5-hostname", f"127.0.0.1:{socks_port}",
                    "http://cp.cloudflare.com/generate_204"], timeout=25)
        text = (curl.out or "").strip().split()
        code = text[0] if text else "000"
        size = int(text[1]) if len(text) > 1 and text[1].isdigit() else 0
        result["bytes"] = size
        result["ok"] = code in ("204", "200")
        result["detail"] = (f"request through {protocol} returned HTTP {code}"
                            if result["ok"] else
                            f"request failed with HTTP {code}")
    except OSError as exc:
        result["detail"] = str(exc)
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)
    return result


def port_conflicts() -> list[dict]:
    cfg = config_module.load()
    listening = service.listening_ports()
    wanted = {"ssh": int(cfg.get("ssh.port", 22)),
              "dropbear": int(cfg.get("ssh.dropbear_port", 143)),
              "stunnel": int(cfg.get("ssh.stunnel_port", 777)),
              "ssh_ws": int(cfg.get("ssh_ws.port", 10015))}
    for key, settings in cfg.protocols().items():
        if settings.get("enabled"):
            wanted[key] = int(settings.get("port", 0))
    rows = []
    for name, port in wanted.items():
        owners = listening.get(port)
        rows.append({
            "name": name, "port": port,
            "ok": True,
            "detail": f"in use by {service.port_owner(port) or 'unknown'}" if owners
            else "free (this service is not listening)",
        })
    seen = {}
    for name, port in wanted.items():
        if port in seen:
            rows.append({"name": f"{name} / {seen[port]}", "port": port, "ok": False,
                         "detail": "the same port is configured twice"})
        seen[port] = name
    return rows


def full_report() -> list[tuple[str, list[list]]]:
    cfg = config_module.load()
    info = metrics.os_info()
    store = AccountStore()

    env = [
        ["OS", info["distro"], ""],
        ["Kernel", info["release"], ""],
        ["Host", info["hostname"], ""],
        ["Domain", cfg.get("domain") or "not configured", ""],
        ["IP", metrics.public_ip() or "unknown", ""],
        ["Uptime", ui.human_duration(metrics.uptime_seconds()), ""],
        ["Virtualization", metrics.virtualization(), ""],
    ]
    services_rows = []
    for unit in ("ssh", "sshd", "dropbear", "stunnel4", "veltrix-ws", "xray",
                 "nginx", "apache2", "caddy"):
        if service.unit_exists(unit):
            services_rows.append([unit, service.state(unit), str(service.is_enabled(unit))])
    if not services_rows:
        services_rows.append(["systemd", "NOT AVAILABLE", "-"])

    accounts_rows = []
    for protocol, data in store.stats().items():
        accounts_rows.append([protocol, str(data["active"]), str(data["disabled"]),
                              str(data["expired"]), str(data["total"])])

    traffic_rows = [
        ["Today", ui.human_bytes((lambda: __import__("networking.traffic", fromlist=["traffic"]).today())())],
        ["This month", ui.human_bytes((lambda: __import__("networking.traffic", fromlist=["traffic"]).this_month())())],
        ["This hour", ui.human_bytes((lambda: __import__("networking.traffic", fromlist=["traffic"]).this_hour())())],
    ]

    return [
        ("SERVER", env),
        ("SERVICES", services_rows),
        ("ACCOUNTS", accounts_rows),
        ("TRAFFIC", traffic_rows),
    ]


def print_report() -> None:
    print = ui.safe_print
    for title, rows in full_report():
        ui.section(title)
        ui.table(["Item", "Value"], rows) if len(rows[0]) == 2 or title in ("SERVICES",) \
            else ui.table(["Item", "Value", "Extra"], rows)


def support_report() -> Path:
    cfg = config_module.load().to_json()
    payload = {
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "version": paths.APP_VERSION,
        "config": cfg,
        "report": full_report(),
        "ports": port_conflicts(),
        "health": __import__("monitoring.health", fromlist=["health"]).last(),
        "xray": xray.status(),
        "dropbear": dropbear.status(),
        "stunnel": stunnel.status(),
        "events": [dict(row) for row in get_db().recent_events(30)],
    }
    target = paths.ETC / f"support-{time.strftime('%Y%m%d-%H%M%S')}.json"
    target.write_text(json.dumps(payload, indent=2, default=str))
    return target
