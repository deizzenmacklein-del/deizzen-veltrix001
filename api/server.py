"""Read-only management API with bearer tokens and a rate limit."""

import hashlib
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from core import paths, service
from core.db import get_db
from core.log import audit
from monitoring import metrics

RATE_LIMIT = 60          # requests per minute per key
_lock = threading.Lock()
_calls: dict[str, list[float]] = {}


def create_key(name: str) -> tuple[bool, str]:
    token = "dv_" + secrets.token_urlsafe(32)
    hashed = hashlib.sha256(token.encode()).hexdigest()
    try:
        get_db().execute(
            "INSERT INTO api_keys(name, token_hash, created) VALUES(?,?,?)",
            (name or "key", hashed, int(time.time())))
    except Exception as exc:
        return False, str(exc)
    audit("api", "create_key", "ok", name or "key")
    return True, token


def all_keys() -> list:
    return get_db().query("SELECT id, name, created, last_used, requests, active "
                          "FROM api_keys ORDER BY id")


def revoke(key_id: int) -> None:
    get_db().execute("UPDATE api_keys SET active=0 WHERE id=?", (key_id,))
    audit("api", "revoke_key", "ok", str(key_id))


def _authorised(token: str) -> bool:
    if not token:
        return False
    hashed = hashlib.sha256(token.encode()).hexdigest()
    row = get_db().one("SELECT * FROM api_keys WHERE token_hash=? AND active=1", (hashed,))
    if not row:
        return False
    now = time.time()
    with _lock:
        stamps = [t for t in _calls.get(hashed, []) if now - t < 60]
        if len(stamps) >= RATE_LIMIT:
            _calls[hashed] = stamps
            return False
        stamps.append(now)
        _calls[hashed] = stamps
    get_db().execute("UPDATE api_keys SET last_used=?, requests=requests+1 WHERE id=?",
                     (int(now), row["id"]))
    return True


def _payload(path: str) -> tuple[int, dict]:
    from accounts.store import AccountStore
    from networking import traffic

    db = get_db()
    if path in ("/", "/api", "/api/v1"):
        return 200, {"name": paths.APP_NAME, "version": paths.APP_VERSION,
                     "endpoints": ["/api/v1/health", "/api/v1/status", "/api/v1/accounts",
                                   "/api/v1/traffic", "/api/v1/services"]}
    if path == "/api/v1/health":
        return 200, {"ok": True, "time": int(time.time())}
    if path == "/api/v1/status":
        info = metrics.os_info()
        db_ok, _ = db.integrity()
        return 200, {"hostname": info["hostname"], "os": info["distro"],
                     "kernel": info["release"], "uptime": int(metrics.uptime_seconds()),
                     "load": metrics.load(), "memory": metrics.memory()["percent"],
                     "disk": metrics.disk("/")["percent"], "database": db_ok,
                     "version": paths.APP_VERSION}
    if path == "/api/v1/accounts":
        rows = db.query("SELECT protocol, username, status, expiry, quota FROM accounts")
        return 200, {"accounts": [dict(row) for row in rows],
                     "stats": AccountStore().stats()}
    if path == "/api/v1/traffic":
        return 200, {"today": traffic.today(), "month": traffic.this_month(),
                     "hour": traffic.this_hour(),
                     "users": traffic.per_user("month")[:50]}
    if path == "/api/v1/services":
        from protocols import xray

        return 200, {"xray": xray.status()["state"],
                     "web": service.state("nginx") if service.unit_exists("nginx")
                     else service.state("apache2"),
                     "ssh": service.state("ssh") if service.unit_exists("ssh")
                     else service.state("sshd")}
    return 404, {"error": "unknown endpoint"}


class Handler(BaseHTTPRequestHandler):
    server_version = "VeltrixAPI/1.0"

    def log_message(self, fmt, *args):  # keep the journal clean
        return

    def _send(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        token = ""
        header = self.headers.get("Authorization", "")
        if header.lower().startswith("bearer "):
            token = header[7:].strip()
        token = token or self.headers.get("X-API-Key", "")
        if not _authorised(token):
            self._send(401, {"error": "bad or missing API key, or the rate limit is hit"})
            return
        path = self.path.split("?")[0].rstrip("/") or "/"
        try:
            code, body = _payload(path)
        except Exception as exc:
            # An API error must never take the service down.
            code, body = 500, {"error": str(exc)}
        self._send(code, body)

    def do_POST(self):  # noqa: N802
        self._send(405, {"error": "the API is read-only"})


def unit_content(port: int = 8787, host: str = "127.0.0.1") -> str:
    return (
        "[Unit]\nDescription=DEIZZEN VELTRIX management API\n"
        "After=network-online.target\n\n[Service]\nType=simple\n"
        f"ExecStart=/usr/bin/python3 {paths.OPT}/veltrix.py api --host {host} --port {port}\n"
        "Restart=always\nRestartSec=3\nNoNewPrivileges=yes\n\n"
        "[Install]\nWantedBy=multi-user.target\n")


def enable_service(port: int = 8787, host: str = "127.0.0.1") -> tuple[bool, str]:
    try:
        service.write_unit("veltrix-api", unit_content(port, host))
    except OSError as exc:
        return False, str(exc)
    service.control("veltrix-api", "enable")
    result = service.control("veltrix-api", "restart")
    return result.ok, ("API started on " + f"{host}:{port}." if result.ok
                       else (result.err or "").strip())


def disable_service() -> tuple[bool, str]:
    service.control("veltrix-api", "stop")
    service.control("veltrix-api", "disable")
    return True, "The API is stopped."


def status() -> dict:
    return {"state": service.state("veltrix-api"),
            "keys": len(all_keys()),
            "port": 8787}


def serve(host: str = "127.0.0.1", port: int = 8787) -> None:
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"DEIZZEN VELTRIX API on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
