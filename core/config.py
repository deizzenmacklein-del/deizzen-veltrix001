"""Configuration: validated JSON, atomic writes, backups and defaults."""

import copy
import json
import os
import shutil
import tempfile
import time
from typing import Any

from . import paths
from .log import get

log = get("config")

DEFAULTS: dict[str, Any] = {
    "version": 1,
    "domain": "",
    "subdomains": [],
    "email": "",
    "web_server": "nginx",
    "installed_at": "",
    "ssh": {
        "port": 22,
        "dropbear_port": 143,
        "stunnel_port": 777,
        "per_account_sessions": 1,
        "max_sessions_enforced": True,
        "allow_root_login": False,
        "password_auth": True,
        "public_key_auth": True,
        "banner": "",
    },
    "ssh_ws": {
        "enabled": True,
        "listen": "127.0.0.1",
        "port": 10015,
        "path": "/sshws",
        "target_host": "127.0.0.1",
        "target_port": 22,
        "tls": False,
    },
    "xray": {
        "enabled": True,
        "binary": "",
        "config": "",
        "unit": "",
        "tag_prefix": "veltrix",
        "protocols": {
            "vless_ws": {"enabled": True, "port": 10001, "path": "/vlessws", "transport": "ws"},
            "vless_grpc": {"enabled": False, "port": 10004, "service": "vlessgrpc"},
            "vmess_ws": {"enabled": True, "port": 10002, "path": "/vmessws"},
            "trojan_ws": {"enabled": True, "port": 10003, "path": "/trojanws"},
            "shadowsocks": {"enabled": False, "port": 10005, "method": "aes-256-gcm"},
        },
    },
    "traffic": {
        "sample_seconds": 300,
        "quota_default_gb": 0,
        "enforce_quota": False,
        "keep_days": 180,
    },
    "sessions": {"poll_seconds": 60},
    "backup": {"dir": "", "keep": 7, "remote": "", "auto": False, "hour": 3},
    "notify": {
        "enabled": False,
        "telegram_token": "",
        "telegram_chat": "",
        "expiry_days": 3,
        "disk_warn_percent": 85,
    },
    "cloudflare": {"enabled": False},
    "security": {"fail2ban": False, "firewall": "auto"},
    "theme": {"compact": False, "width": 96},
}


def deep_merge(base: dict, extra: dict) -> dict:
    """Return base updated by extra, keeping nested defaults."""
    out = copy.deepcopy(base)
    for key, value in (extra or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = value
    return out


class Config:
    def __init__(self, path=None):
        self.path = paths.Path(path or paths.CONFIG_FILE)
        self.data: dict[str, Any] = copy.deepcopy(DEFAULTS)

    # -- loading ------------------------------------------------------------
    def load(self) -> "Config":
        if not self.path.exists():
            return self
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            log.error("cannot read %s: %s", self.path, exc)
            backup = self.path.with_suffix(".corrupt")
            try:
                shutil.copy2(self.path, backup)
            except OSError:
                pass
            raise ValueError(f"Configuration is not valid JSON: {exc}") from exc
        if not isinstance(raw, dict):
            raise ValueError("Configuration root must be an object")
        self.data = deep_merge(DEFAULTS, raw)
        return self

    def exists(self) -> bool:
        return self.path.exists()

    # -- access -------------------------------------------------------------
    def get(self, key: str, default=None):
        node: Any = self.data
        for part in key.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def set(self, key: str, value: Any) -> None:
        parts = key.split(".")
        node = self.data
        for part in parts[:-1]:
            if not isinstance(node.get(part), dict):
                node[part] = {}
            node = node[part]
        node[parts[-1]] = value

    # -- saving -------------------------------------------------------------
    def save(self) -> None:
        validate(self.data)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            try:
                shutil.copy2(self.path, self.path.with_suffix(".json.bak"))
            except OSError:
                pass
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".config-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(self.data, handle, indent=2, sort_keys=False)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        log.debug("configuration saved to %s", self.path)

    def to_json(self) -> str:
        return json.dumps(self.data, indent=2)

    # -- convenience --------------------------------------------------------
    def port(self, key: str, default: int = 0) -> int:
        value = self.get(key, default)
        try:
            return int(value)
        except (TypeError, ValueError):
            return default

    def protocols(self) -> dict:
        return self.get("xray.protocols", {}) or {}


_PORT_LIMITS = (1, 65535)


def validate(data: dict) -> None:
    """Raise ValueError for values that would break the services."""
    def port(path: str, value) -> int:
        try:
            number = int(value)
        except (TypeError, ValueError):
            raise ValueError(f"{path} must be a number") from None
        if not _PORT_LIMITS[0] <= number <= _PORT_LIMITS[1]:
            raise ValueError(f"{path} must be between 1 and 65535")
        return number

    seen: dict[int, str] = {}
    keys = [
        ("ssh.port", data.get("ssh", {}).get("port")),
        ("ssh.dropbear_port", data.get("ssh", {}).get("dropbear_port")),
        ("ssh.stunnel_port", data.get("ssh", {}).get("stunnel_port")),
        ("ssh_ws.port", data.get("ssh_ws", {}).get("port")),
    ]
    for entry, value in (data.get("xray", {}).get("protocols") or {}).items():
        if value.get("enabled"):
            keys.append((f"xray.protocols.{entry}.port", value.get("port")))

    for name, value in keys:
        if value in (None, ""):
            continue
        number = port(name, value)
        if number in seen:
            raise ValueError(f"port {number} is used by both {seen[number]} and {name}")
        seen[number] = name

    web = data.get("web_server", "nginx")
    if web not in ("nginx", "apache", "caddy", "none"):
        raise ValueError("web_server must be nginx, apache, caddy or none")

    sessions = data.get("ssh", {}).get("per_account_sessions")
    if not isinstance(sessions, int) or not 0 <= sessions <= 100:
        raise ValueError("ssh.per_account_sessions must be 0-100")


_cached: Config | None = None


def load(force: bool = False) -> Config:
    global _cached
    if _cached is None or force:
        _cached = Config().load()
    return _cached


def reset(path=None) -> Config:
    global _cached
    _cached = Config(path).load() if paths.Path(path or paths.CONFIG_FILE).exists() else Config(path)
    return _cached


def ensure_defaults() -> Config:
    cfg = load()
    if not cfg.exists():
        cfg.data["installed_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        cfg.save()
    return cfg
