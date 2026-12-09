"""System identity, license record, announcements and maintenance mode.

The license is a local record, not copy protection. It can never block the
administrator from the server, and it can never change an account.
"""

import hashlib
import json
import shutil
import time
from pathlib import Path

from core import config as config_module
from core import paths, ui
from core.db import get_db
from core.log import audit
from core.run import run

IDENTITY_FILE = paths.STATE_DIR / "identity.json"
LICENSE_FILE = paths.ETC / "license.json"
ANNOUNCEMENT_FILE = paths.ETC / "announcement.txt"
WEB_INDEX = Path("/var/www/veltrix/index.html")
MAINTENANCE_BACKUP = paths.STATE_DIR / "index-maintenance-backup.html"


def system_id() -> str:
    """A stable short identity from the machine id and the host name."""
    material = ""
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            material = Path(path).read_text().strip()
            if material:
                break
        except OSError:
            continue
    material += __import__("socket").gethostname()
    return hashlib.sha256(material.encode()).hexdigest()[:16].upper()


def identity() -> dict:
    cfg = config_module.load()
    info = {"system_id": system_id(), "version": paths.APP_VERSION,
            "installed_at": cfg.get("installed_at") or "", "hostname": __import__("socket").gethostname(),
            "domain": cfg.get("domain") or "", "path": str(paths.OPT)}
    try:
        paths.STATE_DIR.mkdir(parents=True, exist_ok=True)
        IDENTITY_FILE.write_text(json.dumps(info, indent=2))
    except OSError:
        pass
    return info


def installation_info() -> list[tuple[str, str]]:
    cfg = config_module.load()
    info = identity()
    return [("Version", info["version"]), ("System ID", info["system_id"]),
            ("Installed", info["installed_at"] or "unknown"),
            ("Host name", info["hostname"]), ("Domain", info["domain"] or "not configured"),
            ("Code path", info["path"]), ("Config", str(paths.CONFIG_FILE)),
            ("Database", str(paths.DB_FILE))]


def activate_license(file_path: str) -> tuple[bool, str]:
    """Read a license file: {system_id, expiry, note, sha256}."""
    try:
        data = json.loads(Path(file_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return False, f"Cannot read the license: {exc}"
    for key in ("system_id", "expiry"):
        if key not in data:
            return False, f"The license has no {key}."
    body = dict(data)
    claimed = body.pop("sha256", "")
    computed = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    if claimed and claimed != computed:
        return False, "The license checksum does not match. The file was changed."
    if data["system_id"] != system_id():
        return False, (f"This license is for {data['system_id']}, "
                       f"but this server is {system_id()}.")
    try:
        LICENSE_FILE.write_text(json.dumps(data, indent=2))
        LICENSE_FILE.chmod(0o600)
    except OSError as exc:
        return False, str(exc)
    audit("license", "activate", "ok", str(data.get("expiry")))
    return True, "License record saved."


def license_state() -> dict:
    state = {"present": False, "valid": False, "expiry": "", "days": 0, "note": ""}
    try:
        data = json.loads(LICENSE_FILE.read_text())
    except (OSError, ValueError):
        return state
    state["present"] = True
    state["note"] = data.get("note", "")
    try:
        expiry = int(data.get("expiry", 0))
        state["expiry"] = time.strftime("%Y-%m-%d", time.localtime(expiry))
        state["days"] = int((expiry - time.time()) // 86400)
        state["valid"] = expiry > time.time() and data.get("system_id") == system_id()
    except (TypeError, ValueError):
        pass
    return state


def verify_license() -> tuple[bool, str]:
    state = license_state()
    if not state["present"]:
        return False, "No license record. The system runs normally without one."
    if not state["valid"]:
        return False, (f"The license for {state['expiry']} is expired or belongs to "
                       "another server. Nothing is blocked.")
    return True, f"License is valid until {state['expiry']}."


# -- announcements and maintenance ------------------------------------------

def announcement() -> str:
    try:
        return ANNOUNCEMENT_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def set_announcement(text: str) -> tuple[bool, str]:
    try:
        ANNOUNCEMENT_FILE.parent.mkdir(parents=True, exist_ok=True)
        ANNOUNCEMENT_FILE.write_text(text.rstrip() + "\n", encoding="utf-8")
        ANNOUNCEMENT_FILE.chmod(0o644)
    except OSError as exc:
        return False, str(exc)
    get_db().set_setting("announcement_updated", str(int(time.time())))
    audit("announcement", "save", "ok", text[:60])
    return True, "Announcement saved. It is shown on the web page and in the menu."


def maintenance_mode() -> bool:
    return bool(config_module.load().get("maintenance.enabled", False))


def set_maintenance(enabled: bool, message: str = "") -> tuple[bool, str]:
    cfg = config_module.load()
    cfg.set("maintenance.enabled", bool(enabled))
    if message:
        cfg.set("maintenance.message", message)
        set_announcement(message)
    cfg.save()
    web = _write_web_page(enabled)
    audit("maintenance", "enable" if enabled else "disable", "ok", web)
    if enabled:
        return True, ("Maintenance mode is on. The web page shows a notice; "
                      "SSH and the protocols keep working.")
    return True, "Maintenance mode is off. The normal web page is back."


def _write_web_page(maintenance: bool) -> str:
    text = announcement()
    if not WEB_INDEX.parent.exists():
        return "no web root"
    try:
        if maintenance:
            if WEB_INDEX.exists() and not MAINTENANCE_BACKUP.exists():
                shutil.copy2(WEB_INDEX, MAINTENANCE_BACKUP)
            WEB_INDEX.write_text(
                "<!doctype html><meta charset='utf-8'><title>Maintenance</title>"
                "<style>body{font-family:system-ui;background:#0b1220;color:#dbeafe;"
                "display:flex;align-items:center;justify-content:center;height:100vh;"
                "margin:0}div{max-width:520px;text-align:center}h1{font-weight:600}"
                "</style><div><h1>Maintenance</h1><p>"
                + (text or "The server is under maintenance. Please try again later.")
                + "</p></div>\n", encoding="utf-8")
            return "maintenance page written"
        if MAINTENANCE_BACKUP.exists():
            shutil.copy2(MAINTENANCE_BACKUP, WEB_INDEX)
            MAINTENANCE_BACKUP.unlink()
            return "original page restored"
        WEB_INDEX.write_text("<!doctype html><title>Server</title><h1>It works</h1>\n",
                             encoding="utf-8")
        return "default page written"
    except OSError as exc:
        return f"web page not changed: {exc}"


def history(limit: int = 20) -> list:
    return get_db().recent_events(limit, module="maintenance")
