#!/usr/bin/env python3
"""Live integration test for the Xray engine.

It builds a real server config from the account database, starts a real Xray
server, then starts a real Xray client for each protocol and sends an HTTP
request through the SOCKS port. A protocol passes only when the request comes
back with HTTP 204 or 200.

Run it on a machine with an Xray binary:
    python3 tests/live_xray.py /usr/local/bin/xray
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TMP = tempfile.mkdtemp(prefix="veltrix-live-")
os.environ["VELTRIX_ETC"] = TMP + "/etc"
os.environ["VELTRIX_LOG"] = TMP + "/log"
os.environ["VELTRIX_RUN"] = TMP + "/run"
os.environ["VELTRIX_BACKUPS"] = TMP + "/etc/backups"
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

BINARY = sys.argv[1] if len(sys.argv) > 1 else "/usr/local/bin/xray"
if not (os.access(BINARY, os.X_OK)):
    print(f"SKIP: no Xray binary at {BINARY}")
    sys.exit(2)


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


from accounts.store import AccountStore  # noqa: E402
from core import config, paths  # noqa: E402
from core.run import run  # noqa: E402
from protocols import links, xray  # noqa: E402

paths.ensure_layout()

# -- settings ---------------------------------------------------------------
cfg = config.load(force=True)
cfg.set("domain", "test.local")
api_port = free_port()
xray.API_PORT = api_port
ports = {key: free_port() for key in ("vless_ws", "vmess_ws", "trojan_ws", "shadowsocks")}
for key, port in ports.items():
    cfg.set(f"xray.protocols.{key}.enabled", True)
    cfg.set(f"xray.protocols.{key}.port", port)
cfg.set("xray.protocols.shadowsocks.method", "aes-256-gcm")
cfg.set("xray.protocols.vless_grpc.enabled", False)
cfg.save()

# The discovery step must find our binary.
cfg.set("xray.binary", BINARY)
cfg.set("xray.config", TMP + "/xray/config.json")
cfg.save()
xray.discover(force=True)
print(f"binary : {xray.binary()}")

store = AccountStore()
store.create("vless", "Deizzen", uuid="11111111-2222-3333-4444-555555555555")
store.create("vmess", "DEIZZEN", uuid="21111111-2222-3333-4444-555555555555")
store.create("trojan", "DeizzenVeltrix", secret="p@ss word-123")
import base64  # noqa: E402

store.create("shadowsocks", "Veltrix01",
             secret=base64.b64encode(os.urandom(16)).decode())

# -- build and validate -----------------------------------------------------
server_config = xray.build_config(store, cfg)
server_file = Path(TMP + "/xray/config.json")
server_file.parent.mkdir(parents=True, exist_ok=True)
server_file.write_text(json.dumps(server_config, indent=2))
print(f"config : {server_file} ({len(server_config['inbounds'])} inbounds)")

test = xray.validate(str(server_file))
print(f"validate: rc={test.rc} {(test.out or test.err).strip().splitlines()[-1]}")
if not test.ok:
    sys.exit(1)

# -- run the server ---------------------------------------------------------
log = open(TMP + "/server.log", "w")
server = subprocess.Popen([BINARY, "run", "-c", str(server_file)],
                          stdout=log, stderr=subprocess.STDOUT)
try:
    deadline = time.time() + 12
    live = set()
    while time.time() < deadline and len(live) < len(ports):
        live = {key for key, port in ports.items() if port_listening(port)} if False else live
        live = set()
        for key, port in ports.items():
            with socket.socket() as probe:
                probe.settimeout(0.3)
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    live.add(key)
        time.sleep(0.3)
    print(f"listening: {sorted(live)}")
    if not live:
        print("FAIL: the server did not open any inbound port")
        print(open(TMP + "/server.log").read()[-1000:])
        sys.exit(1)

    # -- test each protocol through a real client --------------------------
    metadata = {
        "vless": {"vless_ws": "vless"},
        "vmess": {"vmess_ws": "vmess"},
        "trojan": {"trojan_ws": "trojan"},
        "shadowsocks": {"shadowsocks": "shadowsocks"},
    }
    results = {}
    for protocol, mapping in metadata.items():
        key = list(mapping)[0]
        if key not in live:
            results[protocol] = "not listening"
            continue
        account = store.all(protocol)[0]
        settings = cfg.protocols()[key]
        socks_port = free_port()
        client_config = links.client_config(
            protocol, "127.0.0.1", settings["port"],
            uuid=account.uuid, password=account.secret,
            path=settings.get("path", "/"), sni="", tls=False,
            method=settings.get("method", "aes-256-gcm"))
        client_config["inbounds"] = [
            {"listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
             "settings": {"udp": False}}]
        client_file = Path(TMP) / f"client-{protocol}.json"
        client_file.write_text(json.dumps(client_config, indent=2))
        client_log = open(Path(TMP) / f"client-{protocol}.log", "w")
        client = subprocess.Popen([BINARY, "run", "-c", str(client_file)],
                                  stdout=client_log, stderr=subprocess.STDOUT)
        try:
            ready = False
            deadline = time.time() + 8
            while time.time() < deadline:
                with socket.socket() as probe:
                    probe.settimeout(0.2)
                    if probe.connect_ex(("127.0.0.1", socks_port)) == 0:
                        ready = True
                        break
                time.sleep(0.2)
            if not ready:
                results[protocol] = "client did not start"
                continue
            curl = run(["curl", "-sS", "--max-time", "25", "-o", "/dev/null",
                        "-w", "%{http_code}", "--socks5-hostname",
                        f"127.0.0.1:{socks_port}",
                        "http://cp.cloudflare.com/generate_204"], timeout=35)
            code = (curl.out or "").strip()
            if curl.ok and code in ("204", "200"):
                results[protocol] = f"pass (HTTP {code})"
            else:
                results[protocol] = f"FAIL (curl {code} {curl.err.strip()[:60]})"
        finally:
            client.terminate()
            try:
                client.wait(timeout=5)
            except subprocess.TimeoutExpired:
                client.kill()
            client_log.close()
finally:
    server.terminate()
    try:
        server.wait(timeout=5)
    except subprocess.TimeoutExpired:
        server.kill()
    log.close()

print()
print("=== RESULT ===")
bad = 0
for protocol, outcome in results.items():
    print(f"{protocol:<12}{outcome}")
    if not outcome.startswith("pass"):
        bad += 1
print()
if bad:
    print("server log tail:")
    print("\n".join(open(TMP + "/server.log").read().splitlines()[-15:]))
print(f"{len(results) - bad}/{len(results)} protocol(s) passed")
sys.exit(1 if bad else 0)
