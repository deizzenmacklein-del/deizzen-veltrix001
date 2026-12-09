"""Payload Generator Studio.

Generates request templates from real settings, validates them, tests them
only against the administrator's own server, and stores custom templates.
"""

import json
import re
import socket
import time

from core import config as config_module
from core import paths, ui
from core.db import get_db
from core.log import audit
from core.run import which, run
from monitoring import metrics

KINDS = {
    "ssh": "SSH Payload",
    "http_custom": "HTTP Custom",
    "apache": "Apache",
    "nginx": "Nginx",
    "jenkins": "Jenkins",
    "websocket": "WebSocket",
    "connect": "HTTP CONNECT",
    "tls": "SSL/TLS",
    "host_header": "Custom Host Header",
    "custom": "Custom HTTP Request",
}

DEFAULTS = {
    "host": "",
    "path": "/",
    "port": 80,
    "method": "GET",
    "tls": False,
    "sni": "",
    "http_version": "1.1",
    "headers": {},
    "user_agent": "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36",
}


def _host() -> str:
    cfg = config_module.load()
    return cfg.get("domain") or metrics.public_ip() or "127.0.0.1"


def generate(kind: str, **options) -> str:
    """Build one request template. Every value comes from the options or config."""
    if kind not in KINDS:
        raise ValueError(f"Unknown payload kind: {kind}")
    cfg = config_module.load()
    host = options.get("host") or _host()
    path = options.get("path") or "/"
    if not path.startswith("/"):
        path = "/" + path
    port = int(options.get("port") or (443 if options.get("tls") else 80))
    method = (options.get("method") or "GET").upper()
    version = options.get("http_version") or "1.1"
    headers: dict = dict(options.get("headers") or {})
    headers.setdefault("Host", host)
    headers.setdefault("User-Agent", options.get("user_agent") or DEFAULTS["user_agent"])
    headers.setdefault("Connection", "Upgrade" if kind in ("websocket", "http_custom") else "keep-alive")

    if kind in ("http_custom", "websocket"):
        headers["Upgrade"] = "websocket"
        headers["Connection"] = "Upgrade"
        if kind == "websocket":
            headers.setdefault("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            headers.setdefault("Sec-WebSocket-Version", "13")
    if kind == "jenkins":
        headers.setdefault("X-Requested-With", "XMLHttpRequest")
    if kind == "apache" or kind == "nginx":
        headers.setdefault("Accept", "*/*")

    lines = [f"{method} {path} HTTP/{version}"]
    lines += [f"{key}: {value}" for key, value in headers.items()]
    body = "\r\n".join(lines)

    if kind == "ssh":
        ssh_port = int(cfg.get("ssh.port", 22))
        ws = cfg.get("ssh_ws", {}) or {}
        payload = (f"GET {ws.get('path', '/sshws')} HTTP/1.1[crlf]Host: {host}[crlf]"
                   "Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]")
        return (f"ssh {options.get('username', 'user')}@{host} -p {ssh_port}\n"
                f"# SSH over WebSocket payload\n{payload}")
    if kind == "connect":
        return f"CONNECT {host}:{port} HTTP/{version}\r\nHost: {host}:{port}\r\n"
    if kind == "tls":
        return (f"openssl s_client -connect {host}:{port} "
                f"-servername {options.get('sni') or host} -quiet")
    return body + "\r\n\r\n"


def crlf_text(text: str) -> str:
    """The [crlf] form that mobile clients expect."""
    return text.replace("\r\n", "[crlf]").rstrip("[crlf]")


def validate(text: str) -> list[str]:
    """Return a list of problems. Empty means the template looks valid."""
    problems = []
    if not text.strip():
        return ["The payload is empty."]
    first = text.splitlines()[0]
    if not re.match(r"^(GET|POST|PUT|HEAD|CONNECT|OPTIONS|DELETE|PATCH|ssh|openssl)\b", first):
        problems.append("The first line is not an HTTP method, an ssh command or openssl.")
    if "Host:" not in text and not first.startswith(("ssh", "openssl")):
        problems.append("There is no Host header.")
    if "[crlf]" in text and "\r\n" in text:
        problems.append("The template mixes [crlf] and real line breaks.")
    if text.count("[crlf]") and text.count("[crlf]") % 2 != 0 and not text.rstrip().endswith("[crlf][crlf]"):
        problems.append("The [crlf] markers look incomplete at the end.")
    try:
        text.encode("ascii")
    except UnicodeEncodeError:
        problems.append("The template has non-ASCII characters.")
    return problems


def _allowed_hosts() -> set[str]:
    cfg = config_module.load()
    hosts = {"127.0.0.1", "localhost", metrics.local_ipv4(), metrics.public_ip()}
    if cfg.get("domain"):
        hosts.add(cfg.get("domain"))
    for row in get_db().domains():
        hosts.add(row["name"])
    return {h for h in hosts if h}


def test(kind: str, text: str, host: str, port: int) -> dict:
    """Send the request to this server only. Never to a third-party host."""
    result = {"ok": False, "detail": "", "status": 0}
    if host not in _allowed_hosts():
        result["detail"] = (f"{host} is not this server. Tests run only against your "
                            "own domain or IP.")
        return result
    request = text.replace("[crlf]", "\r\n")
    if kind in ("ssh", "tls"):
        try:
            with socket.create_connection((host, port), timeout=6) as sock:
                banner = sock.recv(255).decode("latin-1", "replace").strip()
            result["ok"] = banner.startswith(("SSH-", "HTTP/"))
            result["detail"] = banner[:80] or "connected, no banner"
        except OSError as exc:
            result["detail"] = str(exc)
        return result
    if kind in ("http_custom", "websocket") and "Sec-WebSocket-Key" not in request:
        import base64
        import random

        key = base64.b64encode(bytes(random.getrandbits(8) for _ in range(16))).decode()
        request = request.replace("\r\n\r\n", f"\r\nSec-WebSocket-Key: {key}\r\n\r\n")
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            sock.sendall(request.encode("ascii", "replace"))
            data = sock.recv(4096).decode("latin-1", "replace")
        first = data.split("\r\n", 1)[0]
        parts = first.split()
        result["status"] = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        result["ok"] = result["status"] in (101, 200, 204, 301, 302, 400, 403, 404)
        result["detail"] = first or "no answer"
    except OSError as exc:
        result["detail"] = str(exc)
    return result


# -- storage ----------------------------------------------------------------

def save(name: str, kind: str, content: str) -> tuple[bool, str]:
    if not name.strip():
        return False, "Give the payload a name."
    now = int(time.time())
    try:
        get_db().execute(
            "INSERT INTO payloads(name, kind, content, created, updated) VALUES(?,?,?,?,?) "
            "ON CONFLICT(name) DO UPDATE SET kind=excluded.kind, content=excluded.content, "
            "updated=excluded.updated",
            (name.strip(), kind, content, now, now))
    except Exception as exc:
        return False, str(exc)
    audit("payloads", "save", "ok", name)
    return True, f"Payload {name} saved."


def all_payloads() -> list:
    return get_db().query("SELECT * FROM payloads ORDER BY name")


def get(name: str):
    return get_db().one("SELECT * FROM payloads WHERE name=?", (name,))


def delete(name: str) -> tuple[bool, str]:
    cur = get_db().execute("DELETE FROM payloads WHERE name=?", (name,))
    return bool(cur.rowcount), "Deleted." if cur.rowcount else "No such payload."


def export(path: str) -> tuple[bool, str]:
    data = [dict(row) for row in all_payloads()]
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
    except OSError as exc:
        return False, str(exc)
    return True, f"{len(data)} payload(s) written to {path}"


def import_file(path: str) -> tuple[bool, str]:
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        return False, f"Cannot read the file: {exc}"
    if not isinstance(data, list):
        return False, "The file must hold a list of payloads."
    count = 0
    for item in data:
        if not isinstance(item, dict) or "name" not in item or "content" not in item:
            continue
        ok, _ = save(item["name"], item.get("kind", "custom"), item["content"])
        count += 1 if ok else 0
    return True, f"{count} payload(s) imported."


def compare(left: str, right: str) -> list[str]:
    import difflib

    return list(difflib.unified_diff(left.splitlines(), right.splitlines(),
                                     "left", "right", lineterm=""))


def history(limit: int = 15) -> list:
    return get_db().recent_events(limit, module="payloads")


def preset_summary() -> list[tuple[str, str]]:
    """The request shape each target expects, from the real config."""
    cfg = config_module.load()
    domain = cfg.get("domain") or _host()
    ws_path = cfg.get("ssh_ws.path", "/sshws")
    return [
        ("Apache", f"GET / HTTP/1.1 | Host: {domain} (vhost name)"),
        ("Nginx", f"GET / HTTP/1.1 | Host: {domain} (server_name)"),
        ("Jenkins", f"GET /jenkins/ HTTP/1.1 | Host: {domain}"),
        ("WebSocket", f"GET {ws_path} HTTP/1.1 | Upgrade: websocket"),
        ("HTTP CONNECT", f"CONNECT {domain}:443 HTTP/1.1"),
        ("SSH", f"ssh user@{domain} -p {cfg.get('ssh.port', 22)}"),
    ]
