"""Web server configuration for the WebSocket paths.

The web server terminates TLS and forwards each WebSocket path to the local
Xray inbound or to the SSH bridge. Every write is validated, and the previous
file is restored when the server rejects the new one.
"""

import shutil
import time
from pathlib import Path

from core import config as config_module
from core import service
from core.log import audit, get
from core.run import run, which

log = get("webserver")

NGINX_AVAILABLE = Path("/etc/nginx/sites-available")
NGINX_ENABLED = Path("/etc/nginx/sites-enabled")
APACHE_AVAILABLE = Path("/etc/apache2/sites-available")
APACHE_ENABLED = Path("/etc/apache2/sites-enabled")
CADDYFILE = Path("/etc/caddy/Caddyfile")


def planned_locations(cfg=None) -> list[dict]:
    """The WebSocket routes that are enabled right now."""
    cfg = cfg or config_module.load()
    out = []
    if cfg.get("ssh_ws.enabled", True):
        out.append({"path": cfg.get("ssh_ws.path", "/sshws"),
                    "port": int(cfg.get("ssh_ws.port", 10015)), "target": "ssh bridge",
                    "proto": "ssh"})
    for key, label in (("vless_ws", "vless"), ("vmess_ws", "vmess"),
                       ("trojan_ws", "trojan")):
        settings = cfg.protocols().get(key, {}) or {}
        if settings.get("enabled"):
            out.append({"path": settings.get("path", "/" + label), "port": int(settings.get("port", 0)),
                        "target": f"{label} inbound", "proto": label})
    grpc = cfg.protocols().get("vless_grpc", {}) or {}
    if grpc.get("enabled"):
        out.append({"path": "/" + str(grpc.get("service", "vlessgrpc")),
                    "port": int(grpc.get("port", 0)), "target": "vless gRPC", "proto": "grpc"})
    return out


def nginx_site(domain: str, cfg=None) -> str:
    cfg = cfg or config_module.load()
    locations = []
    for item in planned_locations(cfg):
        if item["proto"] == "grpc":
            locations.append(
                f"""
    location = {item['path']} {{
        if ($request_method != "POST") {{ return 404; }}
        client_max_body_size 0;
        grpc_pass grpc://127.0.0.1:{item['port']};
        grpc_read_timeout 3600s;
        grpc_send_timeout 3600s;
    }}"""
            )
            continue
        locations.append(
            f"""
    location {item['path']} {{
        if ($http_upgrade != "websocket") {{ return 404; }}
        proxy_pass http://127.0.0.1:{item['port']};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_connect_timeout 10s;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_buffering off;
    }}"""
        )

    root = _web_root()
    return f"""# Managed by DEIZZEN VELTRIX for {domain}
server {{
    listen 80;
    listen [::]:80;
    server_name {domain};

    root {root};
    index index.html;

    location / {{
        try_files $uri $uri/ =404;
    }}
{''.join(locations)}
}}
"""


def _web_root() -> str:
    root = Path("/var/www/veltrix")
    try:
        root.mkdir(parents=True, exist_ok=True)
        index = root / "index.html"
        if not index.exists():
            index.write_text(
                "<!doctype html><title>Server</title><h1>It works</h1>\n", encoding="utf-8")
    except OSError:
        return "/var/www/html"
    return str(root)


def _backup(path: Path) -> Path | None:
    if not path.exists():
        return None
    target = path.with_suffix(path.suffix + f".bak-{time.strftime('%Y%m%d-%H%M%S')}")
    try:
        shutil.copy2(path, target)
        return target
    except OSError:
        return None


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(path)


# -- nginx ------------------------------------------------------------------

def apply_nginx(domain: str) -> tuple[bool, str]:
    if not which("nginx"):
        return False, "Nginx is not installed."
    site = NGINX_AVAILABLE / f"veltrix-{domain}.conf"
    enabled = NGINX_ENABLED / f"veltrix-{domain}.conf"
    backup = _backup(site)
    _atomic_write(site, nginx_site(domain))
    try:
        if enabled.is_symlink() and not enabled.exists():
            enabled.unlink()
        if not enabled.exists():
            enabled.symlink_to(site)
    except OSError as exc:
        return False, f"Cannot enable the site: {exc}"

    test = run(["nginx", "-t"], timeout=60)
    if not test.ok:
        if backup:
            shutil.copy2(backup, site)
        elif site.exists():
            site.unlink()
        _remove_default_site()
        return False, f"Nginx rejected the config: {(test.err or test.out).strip()[-400:]}"

    _remove_default_site()
    reload_result = service.control("nginx", "reload")
    if not reload_result.ok:
        return False, f"Nginx did not reload: {(reload_result.err or '').strip()}"
    audit("webserver", "apply_nginx", "ok", domain)
    return True, f"Nginx site veltrix-{domain}.conf is active."


def _remove_default_site() -> None:
    for name in ("default", "000-default"):
        link = NGINX_ENABLED / name
        if link.exists() or link.is_symlink():
            try:
                link.unlink()
            except OSError:
                pass


def nginx_status() -> dict:
    if not which("nginx"):
        return {"state": "NOT INSTALLED", "detail": "nginx is not installed"}
    health = service.health("nginx", 80)
    version = run(["nginx", "-v"], timeout=15)
    health["version"] = (version.err or version.out).strip()
    return health


# -- apache -----------------------------------------------------------------

APACHE_TEMPLATE = """# Managed by DEIZZEN VELTRIX for {domain}
<VirtualHost *:80>
    ServerName {domain}
    DocumentRoot {root}
{locations}
    ErrorLog ${{APACHE_LOG_DIR}}/veltrix-{domain}-error.log
    CustomLog ${{APACHE_LOG_DIR}}/veltrix-{domain}-access.log combined
</VirtualHost>
"""


def apache_site(domain: str, cfg=None) -> str:
    cfg = cfg or config_module.load()
    blocks = []
    for item in planned_locations(cfg):
        if item["proto"] == "grpc":
            blocks.append(
                f"\n    # gRPC is not proxied by Apache. Use Nginx for this protocol.\n"
                f"    # The VLESS gRPC inbound stays on 127.0.0.1:{item['port']}.\n")
            continue
        blocks.append(
            f"""
    ProxyPass {item['path']} ws://127.0.0.1:{item['port']}/{item['path'].lstrip('/')}
    ProxyPassReverse {item['path']} ws://127.0.0.1:{item['port']}/{item['path'].lstrip('/')}
    <Location {item['path']}>
        Require all granted
    </Location>""")
    return APACHE_TEMPLATE.format(domain=domain, root=_web_root(), locations="".join(blocks))


def apply_apache(domain: str) -> tuple[bool, str]:
    if not which("apache2ctl"):
        return False, "Apache is not installed."
    for module in ("proxy", "proxy_http", "proxy_wstunnel", "rewrite", "headers"):
        run(["a2enmod", module], timeout=60)
    site = APACHE_AVAILABLE / f"veltrix-{domain}.conf"
    enabled = APACHE_ENABLED / f"veltrix-{domain}.conf"
    backup = _backup(site)
    _atomic_write(site, apache_site(domain))
    try:
        if enabled.is_symlink() and not enabled.exists():
            enabled.unlink()
        if not enabled.exists():
            enabled.symlink_to(site)
    except OSError as exc:
        return False, f"Cannot enable the site: {exc}"

    test = run(["apache2ctl", "configtest"], timeout=60)
    if not test.ok:
        if backup:
            shutil.copy2(backup, site)
        elif site.exists():
            site.unlink()
        return False, f"Apache rejected the config: {(test.err or test.out).strip()[-400:]}"
    if run(["a2dissite", "000-default"], timeout=60).ok:
        pass
    reload_result = service.control("apache2", "reload")
    if not reload_result.ok:
        return False, f"Apache did not reload: {(reload_result.err or '').strip()}"
    audit("webserver", "apply_apache", "ok", domain)
    return True, f"Apache site veltrix-{domain}.conf is active."


# -- caddy ------------------------------------------------------------------

def caddy_block(domain: str, cfg=None) -> str:
    cfg = cfg or config_module.load()
    lines = [f"{domain} {{"]
    for item in planned_locations(cfg):
        if item["proto"] == "grpc":
            lines.append(f"    reverse_proxy /{item['path'].lstrip('/')}* h2c://127.0.0.1:{item['port']}")
        else:
            lines.append(f"    reverse_proxy {item['path']}* 127.0.0.1:{item['port']}")
    lines.append("}")
    return "\n".join(lines)


def apply_caddy(domain: str) -> tuple[bool, str]:
    if not which("caddy"):
        return False, "Caddy is not installed."
    existing = ""
    if CADDYFILE.exists():
        existing = CADDYFILE.read_text(encoding="utf-8")
        backup = _backup(CADDYFILE)
    content = existing
    marker = f"# DEIZZEN VELTRIX {domain}"
    if marker in existing:
        head = existing.split(marker)[0].rstrip()
        content = head + "\n\n" + marker + "\n" + caddy_block(domain) + "\n"
    else:
        content = existing.rstrip() + "\n\n" + marker + "\n" + caddy_block(domain) + "\n"
    _atomic_write(CADDYFILE, content)
    test = run(["caddy", "validate", "--config", str(CADDYFILE)], timeout=60)
    if not test.ok:
        if CADDYFILE.exists() and existing:
            CADDYFILE.write_text(existing, encoding="utf-8")
        return False, f"Caddy rejected the config: {(test.err or test.out).strip()[-400:]}"
    reload_result = service.control("caddy", "reload")
    if not reload_result.ok:
        return False, f"Caddy did not reload: {(reload_result.err or '').strip()}"
    return True, f"Caddy serves {domain}."


def apply(domain: str, server: str | None = None) -> tuple[bool, str]:
    cfg = config_module.load()
    server = server or cfg.get("web_server", "nginx")
    if server == "nginx":
        return apply_nginx(domain)
    if server == "apache":
        return apply_apache(domain)
    if server == "caddy":
        return apply_caddy(domain)
    return False, "No web server is configured."


def installed_servers() -> dict:
    return {
        "nginx": bool(which("nginx")),
        "apache": bool(which("apache2ctl") or which("apache2")),
        "caddy": bool(which("caddy")),
    }


def status() -> dict:
    cfg = config_module.load()
    server = cfg.get("web_server", "nginx")
    if server == "nginx":
        return nginx_status()
    if server == "apache":
        return service.health("apache2", 80)
    if server == "caddy":
        return service.health("caddy", 80)
    return {"state": "NOT CONFIGURED", "detail": "web_server is none"}
