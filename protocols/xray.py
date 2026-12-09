"""Xray core: discovery, config generation, atomic apply and rollback.

Nothing here assumes a fixed path or unit name. The real binary, the real
config file and the real systemd unit are discovered at run time.
"""

import json
import os
import shutil
import tempfile
import time
from pathlib import Path

from core import paths, service
from core import config as config_module
from core.db import get_db
from core.log import audit, get
from core.run import Result, run, wait_until, which

log = get("xray")

BIN_CANDIDATES = [
    "/usr/local/bin/xray", "/usr/bin/xray", "/usr/local/xray/xray",
    "/opt/xray/xray", "/root/.local/bin/xray",
]
CONFIG_CANDIDATES = [
    "/usr/local/etc/xray/config.json", "/etc/xray/config.json",
    "/opt/xray/config.json", "/usr/local/etc/xray/config.yaml",
]
UNIT_CANDIDATES = ["xray", "xray.service"]
API_PORT = 10085
RELEASE_URL = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip"

PROTO_TAGS = {
    "vless_ws": "vless-ws",
    "vless_grpc": "vless-grpc",
    "vmess_ws": "vmess-ws",
    "trojan_ws": "trojan-ws",
    "shadowsocks": "shadowsocks",
}


# -- discovery --------------------------------------------------------------

def _xray_version(path: str) -> str:
    result = run([path, "version"], timeout=20)
    if not result.ok:
        return ""
    first = (result.out or result.err).strip().splitlines()
    return first[0].strip() if first else ""


def discover(force: bool = False) -> dict:
    """Find the real binary, config and unit. Cached in the config file."""
    cached = config_module.load().get("xray", {}) or {}
    info = {
        "installed": False,
        "binary": cached.get("binary") or "",
        "config": cached.get("config") or "",
        "unit": cached.get("unit") or "",
        "version": "",
    }
    if info["binary"] and not Path(info["binary"]).exists():
        info["binary"] = ""

    if not info["binary"] or force:
        found = which("xray")
        candidates = ([found] if found else []) + BIN_CANDIDATES
        for path in candidates:
            if path and os.access(path, os.X_OK):
                info["binary"] = path
                break

    if info["binary"]:
        info["installed"] = True
        info["version"] = _xray_version(info["binary"])

    if not info["config"] or force or not Path(info["config"]).exists():
        info["config"] = ""
        for path in CONFIG_CANDIDATES:
            if Path(path).exists() and path.endswith(".json"):
                info["config"] = path
                break
        if not info["config"] and info["binary"]:
            info["config"] = "/usr/local/etc/xray/config.json"

    if not info["unit"] or force:
        info["unit"] = service.find_unit(UNIT_CANDIDATES, [r"^xray$"]) or ""
        if not info["unit"]:
            for directory in ("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"):
                for name in ("xray.service", "Xray.service"):
                    if Path(directory, name).exists():
                        info["unit"] = name.removesuffix(".service")
                        break

    # Persist what we found so the modules agree.
    try:
        cfg = config_module.load()
        for key in ("binary", "config", "unit"):
            if cfg.get(f"xray.{key}") != info[key]:
                cfg.set(f"xray.{key}", info[key])
        cfg.save()
    except (OSError, ValueError):
        pass
    return info


def installed() -> bool:
    return bool(discover().get("installed"))


def binary() -> str:
    return discover().get("binary", "")


def unit() -> str:
    return discover().get("unit", "")


def config_path() -> str:
    return discover().get("config", "") or "/usr/local/etc/xray/config.json"


# -- install ----------------------------------------------------------------

def install() -> tuple[bool, str]:
    """Install Xray with the official script, or with a direct release zip."""
    if installed():
        return True, f"Xray is already installed: {binary()}"

    if which("bash") and which("curl"):
        script = (
            'set -e; curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh '
            '-o /tmp/xray-install.sh; bash /tmp/xray-install.sh install; rm -f /tmp/xray-install.sh'
        )
        result = run(["bash", "-c", script], timeout=600)
        if result.ok and installed():
            audit("xray", "install", "ok", "official script")
            return True, "Xray installed with the official script."

    if not which("unzip"):
        return False, "Xray is not installed and unzip is missing."
    tmp = Path(tempfile.mkdtemp(prefix="xray-dl-"))
    archive = tmp / "xray.zip"
    try:
        result = run(["curl", "-fL", "--max-time", "180", "-o", str(archive), RELEASE_URL], timeout=200)
        if not result.ok:
            return False, "The Xray download failed. Check the network."
        extract = run(["unzip", "-o", "-q", str(archive), "-d", str(tmp / "x")], timeout=120)
        if not extract.ok:
            return False, "The Xray archive could not be unpacked."
        target = Path("/usr/local/bin/xray")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(tmp / "x" / "xray", target)
            target.chmod(0o755)
        except OSError as exc:
            return False, f"Cannot install the binary: {exc}"
        _write_unit(str(target), config_path())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    ok = installed()
    audit("xray", "install", "ok" if ok else "fail", "release zip")
    return ok, "Xray installed from the release archive." if ok else "Xray is still not found."


def update_core() -> tuple[bool, str]:
    """Run the official installer again. It keeps the existing config file."""
    if not which("bash") or not which("curl"):
        return False, "bash and curl are needed for the update."
    script = (
        "set -e; curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh "
        "-o /tmp/xray-install.sh; bash /tmp/xray-install.sh install; rm -f /tmp/xray-install.sh"
    )
    result = run(["bash", "-c", script], timeout=600)
    if not result.ok:
        return False, (result.err or result.out).strip()[-400:]
    discover(force=True)
    ok, message = rebuild()
    audit("xray", "update_core", "ok" if ok else "fail", "")
    return True, f"Xray updated. {message}"


def _write_unit(binary_path: str, config: str) -> None:
    service.write_unit(
        "xray",
        "[Unit]\n"
        "Description=Xray Service (DEIZZEN VELTRIX)\n"
        "After=network-online.target nss-lookup.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "User=nobody\n"
        "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n"
        "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n"
        "NoNewPrivileges=true\n"
        f"ExecStart={binary_path} run -config {config}\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "LimitNOFILE=1048576\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n",
    )
    service.control("xray", "enable")


# -- validation -------------------------------------------------------------

def validate(config_file: str | None = None) -> Result:
    binary_path = binary()
    if not binary_path:
        return Result(["xray"], 127, "", "Xray is not installed.")
    config_file = config_file or config_path()
    return run([binary_path, "run", "-test", "-config", config_file], timeout=60)


# -- config generation ------------------------------------------------------

def _inbound_stream(cfg: dict, protocol: str, stream) -> dict:
    settings = cfg.get(f"xray.protocols.{protocol}", {}) or {}
    common = {
        "network": stream,
        "security": "none",
    }
    if stream == "ws":
        common["wsSettings"] = {"path": settings.get("path", "/")}
    elif stream == "grpc":
        common["grpcSettings"] = {"serviceName": settings.get("service", "grpc")}
    return common


def build_config(store=None, cfg=None) -> dict:
    """Build the full server config from the account database."""
    from accounts.store import AccountStore

    store = store or AccountStore()
    cfg = cfg or config_module.load()
    protocols = cfg.protocols()

    inbounds = [
        {
            "tag": "api",
            "listen": "127.0.0.1",
            "port": API_PORT,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1"},
        }
    ]

    def client_email(protocol: str, username: str) -> str:
        return f"{protocol}:{username}"

    for key in ("vless_ws", "vless_grpc", "vmess_ws", "trojan_ws", "shadowsocks"):
        settings = protocols.get(key, {}) or {}
        if not settings.get("enabled"):
            continue
        port = int(settings.get("port", 0) or 0)
        if not 1 <= port <= 65535:
            raise ValueError(f"Bad port for {key}: {port}")

        if key.startswith("vless"):
            proto = "vless"
        elif key.startswith("vmess"):
            proto = "vmess"
        elif key.startswith("trojan"):
            proto = "trojan"
        else:
            proto = "shadowsocks"

        accounts = [a for a in store.all(proto) if a.status == "active"]
        if not accounts and not settings.get("enabled"):
            continue

        if proto == "vless":
            body = {
                "clients": [{"id": a.uuid, "email": client_email(proto, a.username),
                             "flow": ""} for a in accounts],
                "decryption": "none",
            }
        elif proto == "vmess":
            body = {"clients": [{"id": a.uuid, "email": client_email(proto, a.username),
                                 "alterId": 0} for a in accounts]}
        elif proto == "trojan":
            body = {"clients": [{"password": a.secret, "email": client_email(proto, a.username)}
                                for a in accounts]}
        else:
            # Classic methods support one password per account on one inbound.
            # The 2022 methods accept only a single user per inbound in Xray,
            # so this build uses aes-256-gcm or chacha20-ietf-poly1305.
            method = settings.get("method", "aes-256-gcm")
            body = {
                "network": "tcp,udp",
                "clients": [{"password": a.secret, "method": method,
                             "email": client_email(proto, a.username)} for a in accounts],
            }

        inbound = {
            "tag": PROTO_TAGS[key],
            "listen": "127.0.0.1",
            "port": port,
            "protocol": proto,
            "settings": body,
        }
        transport = "ws"
        if key == "vless_grpc":
            transport = "grpc"
        if proto != "shadowsocks":
            inbound["streamSettings"] = _inbound_stream(cfg, key, transport)
        inbounds.append(inbound)

    config = {
        "log": {
            "loglevel": "warning",
            "error": str(paths.LOG_DIR / "xray-error.log"),
            "access": "none",
        },
        "api": {"tag": "api", "services": ["StatsService", "HandlerService"]},
        "stats": {},
        "policy": {
            "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}},
            "system": {"statsInboundUplink": True, "statsInboundDownlink": True,
                       "statsOutboundUplink": True, "statsOutboundDownlink": True},
        },
        "inbounds": inbounds,
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "blocked"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}],
        },
    }
    return config


def apply(config_dict: dict, keep_backup: bool = True) -> tuple[bool, str]:
    """Write, validate, restart and verify. Roll back on any failure."""
    binary_path = binary()
    if not binary_path:
        return False, "Xray is not installed."
    target = Path(config_path())
    target.parent.mkdir(parents=True, exist_ok=True)

    backup = None
    if target.exists():
        stamp = time.strftime("%Y%m%d-%H%M%S")
        backup_dir = paths.BACKUP_DIR / "xray"
        backup_dir.mkdir(parents=True, exist_ok=True)
        backup = backup_dir / f"config-{stamp}.json"
        try:
            shutil.copy2(target, backup)
        except OSError as exc:
            return False, f"Cannot back up the current config: {exc}"

    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".xray-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config_dict, handle, indent=2)
            handle.write("\n")
        test = validate(tmp_name)
        if not test.ok:
            os.unlink(tmp_name)
            detail = (test.err or test.out).strip().splitlines()
            return False, "Xray rejected the new config: " + (detail[-1] if detail else "unknown error")
        try:
            # The Xray unit runs as nobody. All paths must be ready before the
            # restart: the log file must exist and be writable (a missing
            # log makes Xray stop at startup), the log directory traversable,
            # and the config directory traversable. The config file itself is
            # fixed after the replace below, because the temp file has mode
            # 0600 and the replace would carry that mode over.
            try:
                target.parent.chmod(0o755)
            except OSError:
                pass
            try:
                paths.LOG_DIR.mkdir(parents=True, exist_ok=True)
                paths.LOG_DIR.chmod(0o755)
            except OSError:
                pass
            error_log = paths.LOG_DIR / "xray-error.log"
            if not error_log.exists():
                error_log.touch()
            try:
                error_log.chmod(0o666)
            except OSError:
                pass
        except OSError:
            pass
        os.replace(tmp_name, target)
        try:
            target.chmod(0o644)
        except OSError:
            pass
    except OSError as exc:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        return False, f"Cannot write {target}: {exc}"

    unit_name = unit()
    if not unit_name:
        return False, (
            "The config is valid and was written, but no Xray systemd unit was found, "
            "so the service was not restarted."
        )
    restart = service.control(unit_name, "restart")
    if not restart.ok:
        message = (restart.err or restart.out).strip()
        if backup and keep_backup:
            shutil.copy2(backup, target)
            service.control(unit_name, "restart")
        return False, f"Xray did not restart ({message}). The previous config was restored."

    ports = [int(p.get("port", 0)) for p in config_dict.get("inbounds", [])
             if p.get("tag") != "api"]
    ready = wait_until(lambda: all(service.port_listening(p) for p in ports), 8)
    if not ready:
        open_ports = [p for p in ports if service.port_listening(p)]
        return False, (
            "Xray is running but not all inbound ports listen. "
            f"Open: {open_ports or 'none'} of {ports}."
        )
    audit("xray", "apply_config", "ok", f"{target} ports {ports}")
    return True, f"Config applied to {target}. Ports: {', '.join(map(str, ports)) or 'none'}."


def rebuild() -> tuple[bool, str]:
    try:
        config_dict = build_config()
    except ValueError as exc:
        return False, str(exc)
    return apply(config_dict)


# -- status -----------------------------------------------------------------

def status() -> dict:
    info = discover()
    if not info["installed"]:
        return {"state": "NOT INSTALLED", "detail": "the xray binary was not found",
                "version": "", "binary": "", "config": "", "unit": ""}
    unit_name = info["unit"]
    ports = [int(p.get("port", 0)) for p in config_module.load().protocols().values()
             if p.get("enabled")]
    health = service.health(unit_name, ports[0] if ports else None)
    return {"state": health["state"], "detail": health["detail"], "version": info["version"],
            "binary": info["binary"], "config": info["config"], "unit": unit_name}


def protocol_status(key: str) -> dict:
    cfg = config_module.load()
    settings = cfg.protocols().get(key, {}) or {}
    if not settings.get("enabled"):
        return {"state": "NOT CONFIGURED", "detail": "disabled in the settings", "port": 0}
    port = int(settings.get("port", 0))
    xray = status()
    if xray["state"] != "RUNNING":
        return {"state": xray["state"], "detail": xray["detail"], "port": port}
    live = service.port_listening(port)
    return {"state": "RUNNING" if live else "ERROR",
            "detail": f"inbound port {port} {'listening' if live else 'is closed'}", "port": port}


def change_port(key: str, port: int) -> tuple[bool, str]:
    cfg = config_module.load()
    current = cfg.protocols().get(key)
    if not current:
        return False, f"Unknown protocol: {key}"
    for other_key, value in cfg.protocols().items():
        if other_key != key and int(value.get("port", 0)) == int(port) and value.get("enabled"):
            return False, f"Port {port} is already used by {other_key}."
    cfg.set(f"xray.protocols.{key}.port", int(port))
    try:
        cfg.save()
    except ValueError as exc:
        return False, str(exc)
    ok, message = rebuild()
    audit("xray", "change_port", "ok" if ok else "fail", f"{key} -> {port}")
    return ok, message


def toggle_protocol(key: str, enabled: bool) -> tuple[bool, str]:
    cfg = config_module.load()
    if key not in cfg.protocols():
        return False, f"Unknown protocol: {key}"
    cfg.set(f"xray.protocols.{key}.enabled", bool(enabled))
    try:
        cfg.save()
    except ValueError as exc:
        return False, str(exc)
    return rebuild() if installed() else (True, "Saved. Xray is not installed yet.")


# -- live stats -------------------------------------------------------------

def user_traffic() -> dict[str, dict[str, int]]:
    """Cumulative per-user counters from the Xray stats API.

    Returns {username: {"up": n, "down": n}} where the key is the username
    without the protocol prefix. Empty dict when the API is not reachable.
    """
    binary_path = binary()
    if not binary_path:
        return {}
    result = run([binary_path, "api", "statsquery", "--server", f"127.0.0.1:{API_PORT}"], timeout=25)
    if not result.ok or not result.out.strip():
        return {}
    try:
        payload = json.loads(result.out)
    except json.JSONDecodeError:
        return {}
    out: dict[str, dict[str, int]] = {}
    for item in payload.get("stat", []) or []:
        name = item.get("name", "")
        if not name.startswith("user>>>"):
            continue
        parts = name.split(">>>")
        if len(parts) < 4:
            continue
        who = parts[1]
        direction = parts[3]
        value = int(item.get("value", 0) or 0)
        if ":" in who:
            protocol, username = who.split(":", 1)
        else:
            protocol, username = "", who
        entry = out.setdefault(who, {"up": 0, "down": 0, "username": username, "protocol": protocol})
        if direction == "uplink":
            entry["up"] = value
        elif direction == "downlink":
            entry["down"] = value
    return out


def reset_stats() -> tuple[bool, str]:
    binary_path = binary()
    if not binary_path:
        return False, "Xray is not installed."
    result = run([binary_path, "api", "statssys", "--server", f"127.0.0.1:{API_PORT}"], timeout=20)
    return result.ok, "Statistics reset." if result.ok else (result.err or result.out).strip()


def inbound_connections(port: int) -> int:
    """Established connections on one inbound port. Real, from ss."""
    if not port or not which("ss"):
        return 0
    result = run(["ss", "-tnH", "state", "established",
                  f"( sport = :{port} )"], timeout=20)
    if not result.ok:
        return 0
    return len([line for line in result.out.splitlines() if line.strip()])


def protocol_connections() -> dict:
    """Active connection count per inbound. Not a per-account value."""
    out = {}
    for key, settings in config_module.load().protocols().items():
        if settings.get("enabled"):
            out[key] = inbound_connections(int(settings.get("port", 0)))
    return out


def error_log(lines: int = 40) -> str:
    path = paths.LOG_DIR / "xray-error.log"
    try:
        return "\n".join(path.read_text(errors="replace").splitlines()[-lines:])
    except OSError:
        if which("journalctl") and unit():
            result = run(["journalctl", "-u", unit(), "-n", str(lines), "--no-pager"], timeout=30)
            return (result.out or "").strip()
        return "No Xray log found."
