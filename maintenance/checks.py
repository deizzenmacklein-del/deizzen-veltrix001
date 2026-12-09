"""Installation checks, dependency handling and repair."""

import os
import platform
import pwd
import stat
from pathlib import Path

from core import config as config_module
from core import paths, service
from core.log import audit
from core.run import run, which
from monitoring import metrics

# command -> Debian package
DEPENDENCIES = {
    "python3": "python3",
    "curl": "curl",
    "jq": "jq",
    "openssl": "openssl",
    "ss": "iproute2",
    "sshd": "openssh-server",
    "useradd": "passwd",
    "nft": "nftables",
    "unzip": "unzip",
    "tar": "tar",
    "socat": "socat",
}

OPTIONAL = {
    "nginx": "nginx",
    "certbot": "certbot",
    "dropbear": "dropbear-bin",
    "stunnel4": "stunnel4",
    "ufw": "ufw",
    "docker": "docker.io",
}


def is_root() -> bool:
    return os.geteuid() == 0


def compatibility() -> list[dict]:
    info = metrics.os_info()
    mem = metrics.memory()
    disk_info = metrics.disk("/")
    checks = []
    checks.append({"name": "Root access", "ok": is_root(),
                   "detail": "root" if is_root() else "run with sudo"})
    checks.append({"name": "OS", "ok": info["distro"].startswith("Ubuntu"),
                   "detail": info["distro"]})
    checks.append({"name": "Architecture", "ok": info["arch"] in ("x86_64", "aarch64"),
                   "detail": info["arch"]})
    checks.append({"name": "systemd", "ok": service.systemd_available(),
                   "detail": "available" if service.systemd_available() else "not available"})
    checks.append({"name": "Memory", "ok": mem["total"] >= 400 * 1024 ** 2,
                   "detail": f"{mem['total'] // 1024 ** 2} MB"})
    checks.append({"name": "Disk", "ok": disk_info["available"] > 1024 ** 3,
                   "detail": f"{disk_info['available'] // 1024 ** 3} GB free"})
    return checks


def dependency_status() -> list[dict]:
    rows = []
    for command, package in DEPENDENCIES.items():
        rows.append({"name": command, "package": package, "ok": bool(which(command)),
                     "required": True})
    for command, package in OPTIONAL.items():
        rows.append({"name": command, "package": package, "ok": bool(which(command)),
                     "required": False})
    return rows


def install_missing(include_optional: bool = False) -> tuple[bool, str]:
    if not is_root():
        return False, "Root is needed to install packages."
    rows = dependency_status()
    packages = []
    for row in rows:
        if row["ok"]:
            continue
        if row["required"] or include_optional:
            if row["package"] not in packages:
                packages.append(row["package"])
    if not packages:
        return True, "Every dependency is installed."
    if not which("apt-get"):
        return False, "apt-get is not available."
    run(["apt-get", "update", "-qq"], timeout=300)
    result = run(["apt-get", "install", "-y", "-qq", *packages], timeout=900)
    if result.ok:
        audit("maintenance", "install_deps", "ok", " ".join(packages))
        return True, "Installed: " + ", ".join(packages)
    return False, (result.err or result.out).strip()[-500:]


def permission_check() -> list[dict]:
    rows = []
    for path, mode in ((paths.ETC, 0o700), (paths.CERT_DIR, 0o700), (paths.DB_FILE, 0o600),
                       (paths.CONFIG_FILE, 0o600)):
        if not Path(path).exists():
            rows.append({"name": str(path), "ok": False, "detail": "missing"})
            continue
        actual = stat.S_IMODE(os.stat(path).st_mode)
        rows.append({"name": str(path), "ok": actual == mode,
                     "detail": f"{oct(actual)} (wanted {oct(mode)})"})
    return rows


def fix_permissions() -> tuple[bool, str]:
    changed = 0
    for path, mode in ((paths.ETC, 0o700), (paths.CERT_DIR, 0o700), (paths.DB_FILE, 0o600),
                       (paths.CONFIG_FILE, 0o600), (paths.CLOUDFLARE_FILE, 0o600)):
        if Path(path).exists():
            try:
                os.chmod(path, mode)
                changed += 1
            except OSError:
                pass
    # The Xray service runs as `nobody` and writes its error log here.
    # The directory must be open and the log file must exist and be writable,
    # or Xray stops at startup and opens no port.
    try:
        paths.LOG_DIR.mkdir(parents=True, exist_ok=True)
        paths.LOG_DIR.chmod(0o755)
        error_log = paths.LOG_DIR / "xray-error.log"
        if not error_log.exists():
            error_log.touch()
        error_log.chmod(0o666)
        changed += 2
    except OSError:
        pass
    return True, f"Permissions fixed on {changed} path(s)."


def validate_config() -> list[dict]:
    rows = []
    cfg = config_module.load()
    try:
        config_module.validate(cfg.data)
        rows.append({"name": "Application config", "ok": True, "detail": str(paths.CONFIG_FILE)})
    except ValueError as exc:
        rows.append({"name": "Application config", "ok": False, "detail": str(exc)})
    from protocols import xray

    if xray.installed():
        result = xray.validate()
        rows.append({"name": "Xray config", "ok": result.ok,
                     "detail": (result.out or result.err).strip().splitlines()[-1][:120]
                     if (result.out or result.err).strip() else "no output"})
    else:
        rows.append({"name": "Xray config", "ok": False, "detail": "Xray is not installed"})
    from domains import webserver

    if which("nginx"):
        test = run(["nginx", "-t"], timeout=40)
        rows.append({"name": "Nginx config", "ok": test.ok,
                     "detail": (test.err or test.out).strip().splitlines()[-1][:120]
                     if (test.err or test.out).strip() else ""})
    if which("apache2ctl"):
        test = run(["apache2ctl", "configtest"], timeout=40)
        rows.append({"name": "Apache config", "ok": test.ok,
                     "detail": (test.err or test.out).strip().splitlines()[-1][:120]})
    return rows


def unit_check() -> list[dict]:
    rows = []
    for unit in ("veltrix-ws", "veltrix-expiry.timer", "veltrix-backup.timer",
                 "veltrix-health.timer", "xray", "nginx", "apache2", "dropbear"):
        if not service.unit_exists(unit):
            rows.append({"name": unit, "ok": False, "detail": "not installed"})
            continue
        state = service.state(unit)
        rows.append({"name": unit, "ok": state == "RUNNING",
                     "detail": f"{state}, enabled={service.is_enabled(unit)}"})
    return rows


def repair() -> tuple[bool, str]:
    """Rebuild the service files and the generated configs from the database."""
    if not is_root():
        return False, "Root is needed to repair the services."
    steps = []
    from protocols import wsbridge, xray

    cfg = config_module.load()
    module_dir = str(Path(__file__).resolve().parent.parent)
    # Dropbear is an optional backup SSH daemon. Install and configure it when
    # it is missing so the dashboard does not show NOT INSTALLED forever.
    try:
        from ssh import dropbear
        if not dropbear.installed():
            ok, message = dropbear.install()
            steps.append(("dropbear install", ok, message))
        if dropbear.installed():
            ok, message = dropbear.configure(int(cfg.get("ssh.dropbear_port", 143)))
            steps.append(("dropbear config", ok, message))
    except Exception as exc:  # pragma: no cover - best effort
        steps.append(("dropbear", False, str(exc)))
    # Shadowsocks is a working protocol; enable it by default when disabled.
    if not cfg.get("xray.protocols.shadowsocks.enabled", False):
        cfg.set("xray.protocols.shadowsocks.enabled", True)
        try:
            cfg.save()
        except ValueError:
            pass
    if cfg.get("ssh_ws.enabled", True):
        ok, message = wsbridge.install_service(cfg, module_dir)
        steps.append(("websocket bridge", ok, message))
    if xray.installed():
        ok, message = xray.rebuild()
        steps.append(("xray config", ok, message))
    if cfg.get("domain"):
        ok, message = __import__("domains.manager", fromlist=["manager"]).apply_web(cfg.get("domain"))
        steps.append(("web server", ok, message))
    ok, message = fix_permissions()
    steps.append(("permissions", ok, message))
    from maintenance import expiry

    ok, message = expiry.install_timer()
    steps.append(("expiry timer", ok, message))
    from core import service as svc

    svc.reload_daemon()
    lines = [f"{'ok' if ok else 'FAIL':4}  {name}: {message}" for name, ok, message in steps]
    good = all(item[1] for item in steps)
    audit("maintenance", "repair", "ok" if good else "partial", "")
    return good, "\n".join(lines)


def file_permissions_summary() -> str:
    return "\n".join(f"{'ok' if row['ok'] else 'FAIL'}  {row['name']}  {row['detail']}"
                     for row in permission_check() + compatibility())
