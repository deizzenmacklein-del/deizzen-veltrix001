"""Reverse proxy targets, virtual hosts and the application gateway.

Each target is a real Nginx location or Apache ProxyPass block inside the
VELTRIX site. The whole site is validated before a reload, and the previous
file is kept.
"""

import time

from core import config as config_module
from core import service, ui
from core.db import get_db
from core.log import audit
from core.run import run, which
from domains import webserver

MARKER_BEGIN = "# BEGIN VELTRIX PROXY TARGETS"
MARKER_END = "# END VELTRIX PROXY TARGETS"
NAME_RE = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$"


def _valid_name(name: str) -> bool:
    import re

    return bool(re.match(NAME_RE, name or ""))


def add(name: str, target: str, path: str = "/", domain: str = "", kind: str = "http",
        tls: bool = False) -> tuple[bool, str]:
    """Register one proxy target. target is host:port or a full URL."""
    if not _valid_name(name):
        return False, "Use 1-32 letters, digits, dot, dash or underscore for the name."
    if not target or " " in target:
        return False, "The target must look like 127.0.0.1:8080."
    if tls:
        target = target.replace("http://", "https://")
    path = path or "/"
    if not path.startswith("/"):
        path = "/" + path
    domain = domain or config_module.load().get("domain") or ""
    try:
        get_db().execute(
            "INSERT INTO proxies(name, domain, path, target, kind, tls, created) "
            "VALUES(?,?,?,?,?,?,?)",
            (name, domain, path, target, kind, 1 if tls else 0, int(time.time())))
    except Exception as exc:
        if "UNIQUE" in str(exc):
            return False, "That name is already used."
        return False, str(exc)
    audit("proxy", "add", "ok", f"{name} -> {target}")
    return apply()


def all_targets() -> list[dict]:
    return [dict(row) for row in get_db().query("SELECT * FROM proxies ORDER BY name")]


def get(name: str):
    return get_db().one("SELECT * FROM proxies WHERE name=?", (name,))


def remove(name: str) -> tuple[bool, str]:
    cur = get_db().execute("DELETE FROM proxies WHERE name=?", (name,))
    if not cur.rowcount:
        return False, "No such target."
    return apply()


def _nginx_blocks(targets: list[dict]) -> str:
    lines = [MARKER_BEGIN]
    for item in targets:
        scheme = "https" if item["tls"] else "http"
        upgrade = ""
        if item["kind"] in ("websocket", "ws"):
            upgrade = (
                '        proxy_http_version 1.1;\n'
                '        proxy_set_header Upgrade $http_upgrade;\n'
                '        proxy_set_header Connection "upgrade";\n')
        lines.append(
            f"    # {item['name']}\n"
            f"    location {item['path']} {{\n"
            f"        proxy_pass {scheme}://{item['target']};\n"
            f"        proxy_set_header Host $host;\n"
            f"        proxy_set_header X-Real-IP $remote_addr;\n"
            f"        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
            f"{upgrade}"
            "        proxy_read_timeout 3600s;\n"
            "    }")
    lines.append(MARKER_END)
    return "\n".join(lines)


def _apache_blocks(targets: list[dict]) -> str:
    lines = [MARKER_BEGIN]
    for item in targets:
        scheme = "https" if item["tls"] else "http"
        ws = "ws" if item["kind"] in ("websocket", "ws") else scheme
        lines.append(f"    # {item['name']}")
        lines.append(f"    ProxyPass {item['path']} {ws}://{item['target']}/")
        lines.append(f"    ProxyPassReverse {item['path']} {ws}://{item['target']}/")
    lines.append(MARKER_END)
    return "\n".join(lines)


def apply(domain: str = "") -> tuple[bool, str]:
    """Rewrite the site with the proxy targets and keep the old file on failure."""
    cfg = config_module.load()
    domain = domain or cfg.get("domain") or ""
    if not domain:
        return False, "Set the primary domain first, then apply the proxy."
    targets = all_targets()
    server = cfg.get("web_server", "nginx")
    if server == "nginx":
        path = webserver.NGINX_AVAILABLE / f"veltrix-{domain}.conf"
        if not path.exists():
            ok, message = webserver.apply_nginx(domain)
            if not ok:
                return False, message
        text = path.read_text(encoding="utf-8")
        block = _nginx_blocks(targets)
        text = _replace_block(text, block)
        return _write_and_reload(path, text, "nginx", domain)
    if server == "apache":
        path = webserver.APACHE_AVAILABLE / f"veltrix-{domain}.conf"
        if not path.exists():
            ok, message = webserver.apply_apache(domain)
            if not ok:
                return False, message
        text = path.read_text(encoding="utf-8")
        block = _apache_blocks(targets)
        text = _replace_block(text, block, "</VirtualHost>")
        return _write_and_reload(path, text, "apache", domain)
    return False, "Reverse proxy templates are written for Nginx and Apache."


def _replace_block(text: str, block: str, before: str = "") -> str:
    if MARKER_BEGIN in text and MARKER_END in text:
        head = text.split(MARKER_BEGIN)[0]
        tail = text.split(MARKER_END, 1)[1]
        return head + block + tail
    if before and before in text:
        return text.replace(before, block + "\n" + before, 1)
    return text.rstrip() + "\n" + block + "\n"


def _write_and_reload(path, text: str, server: str, domain: str) -> tuple[bool, str]:
    import shutil

    backup = path.with_suffix(path.suffix + f".bak-{time.strftime('%Y%m%d-%H%M%S')}")
    try:
        shutil.copy2(path, backup)
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        return False, str(exc)
    test = run(["nginx", "-t"] if server == "nginx" else ["apache2ctl", "configtest"], timeout=60)
    if not test.ok:
        shutil.copy2(backup, path)
        return False, f"{server} rejected the proxy config: {(test.err or test.out)[-300:]}"
    unit = "nginx" if server == "nginx" else "apache2"
    if not service.control(unit, "reload").ok:
        return False, f"{server} did not reload."
    audit("proxy", "apply", "ok", f"{len(all_targets())} target(s)")
    return True, f"{len(all_targets())} proxy target(s) are live in {path.name}."


def health() -> list[dict]:
    """Real HTTP check against each target."""
    out = []
    for item in all_targets():
        scheme = "https" if item["tls"] else "http"
        url = f"{scheme}://{item['target']}{item['path']}"
        result = run(["curl", "-sS", "-o", "/dev/null", "-m", "5", "-w", "%{http_code}", url],
                     timeout=15)
        code = (result.out or "").strip()
        out.append({"name": item["name"], "url": url,
                    "ok": code.isdigit() and int(code) < 500, "code": code,
                    "detail": result.err.strip()[:80] if not result.ok else f"HTTP {code}"})
    return out


def jenkins(name: str = "jenkins", target: str = "127.0.0.1:8080") -> tuple[bool, str]:
    """Add the usual Jenkins proxy in one step."""
    return add(name, target, path="/jenkins/", kind="http", tls=False)


def logs(lines: int = 40) -> str:
    cfg = config_module.load()
    server = cfg.get("web_server", "nginx")
    if server == "nginx":
        return service.service_logs("nginx", lines)
    if server == "apache":
        return service.service_logs("apache2", lines)
    return "No web server log is available."


def vhosts() -> dict:
    """List the virtual hosts and server blocks that exist on disk."""
    import re

    out = {"nginx": [], "apache": []}
    for path in sorted(webserver.NGINX_AVAILABLE.glob("*")) if webserver.NGINX_AVAILABLE.exists() else []:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for match in re.finditer(r"server_name\s+([^;]+);", text):
            out["nginx"].append({"file": path.name, "name": match.group(1).strip()})
    for path in sorted(webserver.APACHE_AVAILABLE.glob("*.conf")) if webserver.APACHE_AVAILABLE.exists() else []:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for match in re.finditer(r"ServerName\s+(\S+)", text):
            out["apache"].append({"file": path.name, "name": match.group(1)})
    return out
