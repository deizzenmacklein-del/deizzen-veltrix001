"""Backup and restore.

A backup is a tar.gz with the state directory, the Xray configuration and the
web server site files, plus a manifest with a SHA-256 checksum.

A restore keeps the current state under a new backup name first.
"""

import hashlib
import json
import shutil
import tarfile
import tempfile
import time
from pathlib import Path

from core import config as config_module
from core import paths
from core.log import audit, get
from core.run import run, which

log = get("backup")

INCLUDE = [
    str(paths.ETC),
    "/usr/local/etc/xray",
    "/etc/xray",
    "/etc/nginx/sites-available",
    "/etc/apache2/sites-available",
    "/etc/caddy/Caddyfile",
    "/etc/ssh/sshd_config.d",
    "/etc/security/limits.d",
]


def backup_dir() -> Path:
    cfg = config_module.load()
    custom = cfg.get("backup.dir") or ""
    target = Path(custom) if custom else paths.BACKUP_DIR
    try:
        target.mkdir(parents=True, exist_ok=True)
        target.chmod(0o700)
    except OSError:
        target = paths.BACKUP_DIR
        target.mkdir(parents=True, exist_ok=True)
    return target


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create(scope: str = "full", note: str = "") -> tuple[bool, dict]:
    """Create one archive. Scope is kept in the manifest and the name."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    target = backup_dir() / f"veltrix-{scope}-{stamp}.tar.gz"
    manifest = {
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
        "scope": scope,
        "host": __import__("socket").gethostname(),
        "version": paths.APP_VERSION,
        "note": note,
        "parts": [],
    }
    existing = [Path(item) for item in INCLUDE if Path(item).exists()]
    if scope == "config":
        existing = [paths.ETC]
    elif scope == "accounts":
        existing = [paths.DB_FILE] if paths.DB_FILE.exists() else []
    elif scope == "xray":
        existing = [Path(p) for p in ("/usr/local/etc/xray", "/etc/xray") if Path(p).exists()]
    elif scope == "domains":
        existing = [Path(p) for p in INCLUDE if "nginx" in p or "apache" in p or "caddy" in p
                    if Path(p).exists()]
    if not existing:
        return False, {"error": "There is nothing to back up yet."}

    tmp_manifest = Path(tempfile.mkdtemp()) / "manifest.json"
    tmp_manifest.write_text(json.dumps(manifest, indent=2))
    try:
        with tarfile.open(target, "w:gz") as archive:
            for item in existing:
                try:
                    archive.add(str(item), arcname=str(item).lstrip("/"))
                    manifest["parts"].append(str(item))
                except OSError as exc:
                    log.warning("cannot add %s: %s", item, exc)
            archive.add(str(tmp_manifest), arcname="manifest.json")
        size = target.stat().st_size
        checksum = _sha256(target)
        (target.with_suffix(".sha256")).write_text(f"{checksum}  {target.name}\n")
        paths.STATE_DIR.mkdir(parents=True, exist_ok=True)
        paths.LAST_BACKUP.write_text(json.dumps({
            "path": str(target), "created": manifest["created"], "size": size,
            "sha256": checksum,
        }))
        prune()
    except OSError as exc:
        target.unlink(missing_ok=True)
        return False, {"error": f"The archive failed: {exc}"}
    finally:
        shutil.rmtree(tmp_manifest.parent, ignore_errors=True)

    audit("backup", "create", "ok", f"{scope} {target.name}")
    manifest.update({"path": str(target), "size": size, "sha256": checksum})
    return True, manifest


def list_backups() -> list[dict]:
    out = []
    for path in sorted(backup_dir().glob("veltrix-*.tar.gz"), reverse=True):
        stat = path.stat()
        validity = "?"
        sidecar = path.with_suffix(".sha256")
        if sidecar.exists():
            try:
                expected = sidecar.read_text().split()[0]
                validity = "ok" if expected == _sha256(path) else "changed"
            except OSError:
                validity = "?"
        out.append({
            "name": path.name, "path": str(path), "size": stat.st_size,
            "when": time.strftime("%Y-%m-%d %H:%M", time.localtime(stat.st_mtime)),
            "integrity": validity,
        })
    return out


def prune(keep: int | None = None) -> int:
    keep = int(keep or config_module.load().get("backup.keep", 7) or 7)
    archives = sorted(backup_dir().glob("veltrix-*.tar.gz"), reverse=True)
    removed = 0
    for path in archives[keep:]:
        try:
            path.unlink()
            path.with_suffix(".sha256").unlink(missing_ok=True)
            removed += 1
        except OSError:
            pass
    return removed


def verify(path: str) -> tuple[bool, str]:
    target = Path(path)
    if not target.exists():
        return False, "The file does not exist."
    sidecar = target.with_suffix(".sha256")
    if sidecar.exists():
        expected = sidecar.read_text().split()[0]
        actual = _sha256(target)
        if expected != actual:
            return False, "The checksum does not match. The file changed or is damaged."
    try:
        with tarfile.open(target, "r:gz") as archive:
            names = archive.getnames()
    except (OSError, tarfile.TarError) as exc:
        return False, f"The archive cannot be read: {exc}"
    return True, f"The archive is valid and holds {len(names)} entries."


def restore(path: str) -> tuple[bool, str]:
    """Restore one archive. The current state is saved first."""
    target = Path(path)
    ok, message = verify(str(target))
    if not ok:
        return False, message
    safety, safety_info = create("config", note="before restore")
    if not safety:
        return False, ("The current configuration could not be backed up, so the restore "
                       f"was stopped: {safety_info.get('error', 'unknown error')}")
    try:
        with tarfile.open(target, "r:gz") as archive:
            members = [m for m in archive.getmembers()
                       if m.name.startswith(("etc/", "usr/local/etc/", "var/"))]
            archive.extractall("/", members=members, filter="data")
    except (OSError, tarfile.TarError) as exc:
        return False, f"The restore failed: {exc}"
    audit("backup", "restore", "ok", target.name)
    return True, (f"Restored {target.name}. The previous state is saved as "
                  f"{safety_info.get('path', 'a new backup')}. Restart services to apply it.")


def delete(path: str) -> tuple[bool, str]:
    target = Path(path)
    if not target.exists():
        return False, "The file does not exist."
    try:
        target.unlink()
        target.with_suffix(".sha256").unlink(missing_ok=True)
    except OSError as exc:
        return False, str(exc)
    return True, f"Deleted {target.name}."


def remote_copy(path: str) -> tuple[bool, str]:
    cfg = config_module.load()
    remote = cfg.get("backup.remote") or ""
    if not remote:
        return False, "No remote destination is configured."
    if which("rsync"):
        result = run(["rsync", "-az", path, remote], timeout=900)
    elif which("scp"):
        result = run(["scp", path, remote], timeout=900)
    else:
        return False, "Neither rsync nor scp is installed."
    audit("backup", "remote_copy", "ok" if result.ok else "fail", remote)
    return result.ok, ("Copied to the remote destination." if result.ok
                       else (result.err or result.out).strip())


def install_timer() -> tuple[bool, str]:
    from core import service

    cfg = config_module.load()
    hour = int(cfg.get("backup.hour", 3) or 3)
    command = f"/usr/local/bin/veltrix backup create --auto"
    try:
        service.write_timer("veltrix-backup", f"*-*-* {hour:02d}:15:00",
                            "DEIZZEN VELTRIX automatic backup", command)
    except OSError as exc:
        return False, str(exc)
    cfg.set("backup.auto", True)
    cfg.save()
    return True, f"Automatic backup is on, every day at {hour:02d}:15."
