"""Filesystem layout for DEIZZEN VELTRIX.

Every path can be moved with an environment variable. The tests use this to
work inside a temporary directory without root.
"""

import os
from pathlib import Path

APP_NAME = "DEIZZEN VELTRIX"
APP_VERSION = "1.1.0"


def _path(env_name: str, default: str) -> Path:
    return Path(os.environ.get(env_name, default))


ETC = _path("VELTRIX_ETC", "/etc/deizzen-veltrix")
OPT = _path("VELTRIX_OPT", "/opt/deizzen-veltrix")
LOG_DIR = _path("VELTRIX_LOG", "/var/log/deizzen-veltrix")
BACKUP_DIR = _path("VELTRIX_BACKUPS", str(ETC / "backups"))
RUN_DIR = _path("VELTRIX_RUN", "/run/deizzen-veltrix")

CONFIG_FILE = ETC / "config.json"
DB_FILE = ETC / "veltrix.db"
LOG_FILE = LOG_DIR / "veltrix.log"
AUDIT_FILE = LOG_DIR / "audit.log"
LOCK_FILE = RUN_DIR / "veltrix.lock"
CLOUDFLARE_FILE = ETC / "cloudflare.ini"
CERT_DIR = ETC / "certs"
STATE_DIR = ETC / "state"

# State files written by the traffic sampler and the health checker.
TRAFFIC_STATE = STATE_DIR / "traffic.json"
NET_STATE = STATE_DIR / "net.json"
HEALTH_STATE = STATE_DIR / "health.json"
LAST_BACKUP = STATE_DIR / "last_backup.json"

SYSTEMD_DIR = Path("/etc/systemd/system")
SSHD_CONFIG_DIR = Path("/etc/ssh/sshd_config.d")
LIMITS_DIR = Path("/etc/security/limits.d")

WS_UNIT = "veltrix-ws"
XRAY_UNIT_HINTS = ("xray", "xray.service")


def ensure_layout() -> None:
    """Create every directory the application writes to.

    A non-root user cannot write to /run or /var/log. That must not stop a
    read-only command, so each failure is ignored here and reported later by
    the action that really needs the path.
    """
    for directory in (ETC, LOG_DIR, BACKUP_DIR, RUN_DIR, CERT_DIR, STATE_DIR):
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
    for directory, mode in ((ETC, 0o700), (CERT_DIR, 0o700)):
        try:
            directory.chmod(mode)
        except OSError:
            pass


def inside_etc(path: Path) -> bool:
    try:
        path.resolve().relative_to(ETC.resolve())
        return True
    except (ValueError, OSError):
        return False
