"""Versioned configuration templates.

Files under templates/ in the project seed the store. Every save creates a new
version, so an old one can always be restored.
"""

import json
import time
from pathlib import Path

from core import paths
from core.db import get_db
from core.log import audit

SEED_DIR = paths.OPT / "templates"
KINDS = ("ssh", "vless", "vmess", "trojan", "websocket", "tls", "nginx", "apache",
         "payload", "custom")


def seed() -> int:
    """Import the shipped template files once, as kind from the file name."""
    if not SEED_DIR.is_dir():
        return 0
    count = 0
    for path in sorted(SEED_DIR.glob("*")):
        if not path.is_file() or not path.suffix in (".conf", ".sh", ".service", ".timer"):
            continue
        kind = "nginx" if "nginx" in path.name else "ssh" if "sshd" in path.name else "custom"
        if any(item["kind"] == kind and item["name"] == path.name for item in list_templates(kind)):
            continue
        ok, _ = save(kind, path.name, path.read_text(encoding="utf-8", errors="replace"),
                     note="seeded from templates/")
        count += 1 if ok else 0
    return count


def save(kind: str, name: str, content: str, note: str = "") -> tuple[bool, str]:
    if not name.strip():
        return False, "The template needs a name."
    if not content.strip():
        return False, "The template is empty."
    db = get_db()
    row = db.one("SELECT MAX(version) v FROM templates WHERE kind=? AND name=?", (kind, name))
    version = int(row["v"] or 0) + 1 if row else 1
    db.execute(
        "INSERT INTO templates(kind, name, version, content, created) VALUES(?,?,?,?,?)",
        (kind, name, version, content, int(time.time())))
    db.add_event("templates", "save", "ok", f"{kind}/{name} v{version} {note}".strip())
    return True, f"{kind}/{name} saved as version {version}."


def list_templates(kind: str | None = None) -> list[dict]:
    if kind:
        rows = get_db().query(
            "SELECT kind, name, MAX(version) version, MAX(created) created FROM templates "
            "WHERE kind=? GROUP BY kind, name ORDER BY name", (kind,))
    else:
        rows = get_db().query(
            "SELECT kind, name, MAX(version) version, MAX(created) created FROM templates "
            "GROUP BY kind, name ORDER BY kind, name")
    return [dict(row) for row in rows]


def versions(kind: str, name: str) -> list[int]:
    rows = get_db().query(
        "SELECT version FROM templates WHERE kind=? AND name=? ORDER BY version DESC",
        (kind, name))
    return [int(row["version"]) for row in rows]


def get(kind: str, name: str, version: int | None = None) -> str | None:
    if version:
        row = get_db().one(
            "SELECT content FROM templates WHERE kind=? AND name=? AND version=?",
            (kind, name, int(version)))
    else:
        row = get_db().one(
            "SELECT content FROM templates WHERE kind=? AND name=? ORDER BY version DESC LIMIT 1",
            (kind, name))
    return row["content"] if row else None


def delete(kind: str, name: str) -> tuple[bool, str]:
    cur = get_db().execute("DELETE FROM templates WHERE kind=? AND name=?", (kind, name))
    return bool(cur.rowcount), "Deleted." if cur.rowcount else "No such template."


def diff(kind: str, name: str, left: int, right: int) -> list[str]:
    import difflib

    a = (get(kind, name, left) or "").splitlines()
    b = (get(kind, name, right) or "").splitlines()
    return list(difflib.unified_diff(a, b, f"v{left}", f"v{right}", lineterm=""))


def export_all(path: str) -> tuple[bool, str]:
    data = {"exported": time.strftime("%Y-%m-%d %H:%M:%S"), "templates": []}
    for item in list_templates():
        for version in versions(item["kind"], item["name"]):
            content = get(item["kind"], item["name"], version)
            data["templates"].append({"kind": item["kind"], "name": item["name"],
                                      "version": version, "content": content})
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
    except OSError as exc:
        return False, str(exc)
    return True, f"{len(data['templates'])} version(s) written to {path}"


def import_all(path: str) -> tuple[bool, str]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return False, f"Cannot read the file: {exc}"
    count = 0
    for item in data.get("templates", []):
        if not isinstance(item, dict) or "content" not in item:
            continue
        ok, _ = save(item.get("kind", "custom"), item.get("name", "imported"), item["content"],
                     note="imported")
        count += 1 if ok else 0
    return True, f"{count} version(s) imported."


def restore_to(kind: str, name: str, version: int, target: str) -> tuple[bool, str]:
    """Write one version back to a file, with a backup of the current file."""
    content = get(kind, name, version)
    if content is None:
        return False, "No such template version."
    path = Path(target)
    try:
        if path.exists():
            path.with_suffix(path.suffix + ".bak").write_text(
                path.read_text(errors="replace"), encoding="utf-8")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    except OSError as exc:
        return False, str(exc)
    audit("templates", "restore", "ok", f"{kind}/{name} v{version} -> {target}")
    return True, f"{kind}/{name} version {version} written to {target}."
