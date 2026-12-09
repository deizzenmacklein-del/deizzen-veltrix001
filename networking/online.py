"""Online users, sessions, devices and protocol connections.

The four numbers are kept apart because they mean different things:

  users    - unique accounts with at least one live session
  sessions - login sessions; one account can have several
  devices  - unique remote addresses, only when the address is visible
  protocol - established TCP connections on a protocol inbound
"""

from core import config as config_module
from core import service
from protocols import xray
from ssh import sessions as ssh_sessions


def ssh_snapshot() -> dict:
    data = ssh_sessions.counts()
    data["note"] = "" if data["devices_known"] else "Remote addresses are not visible in utmp."
    return data


def xray_snapshot() -> dict:
    cfg = config_module.load()
    installed = xray.installed()
    out = {"protocols": {}, "total": 0, "bridge": 0}
    for key, settings in cfg.protocols().items():
        if not settings.get("enabled"):
            out["protocols"][key] = {"port": int(settings.get("port", 0)), "connections": 0,
                                     "state": "NOT CONFIGURED"}
            continue
        port = int(settings.get("port", 0))
        count = xray.inbound_connections(port)
        if not installed:
            state = "NOT INSTALLED"
        elif not service.port_listening(port):
            state = "NOT LISTENING"
        else:
            state = "RUNNING"
        out["protocols"][key] = {"port": port, "connections": count, "state": state}
        out["total"] += count
    if cfg.get("ssh_ws.enabled", True):
        out["bridge"] = xray.inbound_connections(int(cfg.get("ssh_ws.port", 10015)))
    return out


def snapshot() -> dict:
    ssh = ssh_snapshot()
    xr = xray_snapshot()
    return {
        "ssh": ssh,
        "xray": xr,
        "limit_note": ("Connected devices are counted per remote address. "
                       "When a client is behind a carrier NAT, many devices share one address."),
    }


def active_accounts() -> list[str]:
    """Names with a live SSH session or recent protocol traffic."""
    names = set(ssh_sessions.online_users())
    try:
        from accounts.store import AccountStore

        for account in AccountStore().all("ssh"):
            if account.username in names:
                continue
        for entry in xray.user_traffic().values():
            if entry.get("username"):
                names.add(entry["username"])
    except Exception:
        pass
    return sorted(names)


def protocol_connections() -> dict:
    return xray.protocol_connections()


def disconnect(user: str, pid: int | None = None) -> tuple[bool, str]:
    return ssh_sessions.disconnect(user, pid)
