"""Domain and subdomain management."""

import re
import socket

from core import config as config_module
from core.db import get_db
from core.log import audit
from domains import tls, webserver
from monitoring import metrics

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


class DomainError(Exception):
    pass


def validate(name: str) -> str:
    name = (name or "").strip().lower().rstrip(".")
    if not name:
        raise DomainError("The domain is empty.")
    if name.startswith("http://") or name.startswith("https://"):
        raise DomainError("Enter the domain only, without http:// or https://.")
    if "/" in name:
        raise DomainError("Enter the domain only, without a path.")
    if not DOMAIN_PATTERN.match(name):
        raise DomainError(f"'{name}' is not a valid domain name.")
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", name):
        raise DomainError("An IP address is not a domain. Enter a real domain name.")
    return name


def set_primary(name: str) -> dict:
    name = validate(name)
    cfg = config_module.load()
    old = cfg.get("domain") or ""
    cfg.set("domain", name)
    cfg.save()
    db = get_db()
    db.add_domain(name, "primary")
    if old and old != name:
        db.add_domain(old, "sub")
    audit("domains", "set_primary", "ok", f"{old or '-'} -> {name}")
    return {"old": old, "new": name}


def add_subdomain(name: str) -> dict:
    name = validate(name)
    cfg = config_module.load()
    if name == cfg.get("domain"):
        raise DomainError("That is already the primary domain.")
    get_db().add_domain(name, "sub")
    subs = [d for d in (cfg.get("subdomains") or []) if d != name]
    subs.append(name)
    cfg.set("subdomains", subs)
    cfg.save()
    audit("domains", "add_sub", "ok", name)
    return {"name": name, "count": len(subs)}


def remove_subdomain(name: str) -> None:
    name = validate(name)
    cfg = config_module.load()
    get_db().remove_domain(name)
    subs = [d for d in (cfg.get("subdomains") or []) if d != name]
    cfg.set("subdomains", subs)
    cfg.save()


def list_all() -> list[dict]:
    cfg = config_module.load()
    primary = cfg.get("domain") or ""
    rows = []
    for record in get_db().domains():
        rows.append({"name": record["name"], "kind": record["kind"],
                     "primary": record["name"] == primary})
    if primary and not any(row["name"] == primary for row in rows):
        rows.insert(0, {"name": primary, "kind": "primary", "primary": True})
    return rows


def check_dns(name: str) -> dict:
    try:
        name = validate(name)
    except DomainError as exc:
        return {"ok": False, "detail": str(exc), "addresses": []}
    try:
        addresses = sorted({info[4][0] for info in socket.getaddrinfo(name, None)})
    except socket.gaierror as exc:
        return {"ok": False, "detail": f"DNS lookup failed: {exc}", "addresses": []}
    own = metrics.public_ip()
    match = own in addresses if own else False
    if not own:
        detail = f"Resolves to {', '.join(addresses)}. The public IP is not known."
    elif match:
        detail = f"Resolves to {', '.join(addresses)} and this is the server IP."
    else:
        detail = f"Resolves to {', '.join(addresses)}, which is not this server ({own})."
    return {"ok": match or not own, "detail": detail, "addresses": addresses}


def check_connectivity(name: str, ports: tuple[int, ...] = (80, 443)) -> list[dict]:
    out = []
    for port in ports:
        entry = {"port": port, "ok": False, "detail": ""}
        try:
            with socket.create_connection((name, port), timeout=5):
                entry["ok"] = True
                entry["detail"] = "connected"
        except OSError as exc:
            entry["detail"] = str(exc)
        out.append(entry)
    return out


def apply_web(name: str | None = None) -> tuple[bool, str]:
    cfg = config_module.load()
    domain = name or cfg.get("domain") or ""
    if not domain:
        return False, "Set the primary domain first."
    return webserver.apply(domain, cfg.get("web_server", "nginx"))


def change_primary(name: str, reapply: bool = True) -> tuple[bool, str]:
    """Change the domain and rewrite the web server config, with rollback."""
    result = set_primary(name)
    if not reapply:
        return True, f"Primary domain is now {result['new']}. Web config was not changed."
    ok, message = apply_web(result["new"])
    if not ok:
        if result["old"]:
            set_primary(result["old"])
        return False, f"The domain change was rolled back. {message}"
    from protocols import xray

    if xray.installed():
        build_ok, build_message = xray.rebuild()
        if not build_ok:
            return True, (f"Domain set and web server updated, but Xray was not rebuilt: "
                          f"{build_message}")
    return True, f"Primary domain is now {result['new']}. {message}"


def certificate(domain: str | None = None) -> dict:
    cfg = config_module.load()
    return tls.certificate_info(domain or cfg.get("domain") or "")


def issue_certificate(domain: str | None = None, staging: bool = False) -> tuple[bool, str]:
    cfg = config_module.load()
    domain = domain or cfg.get("domain") or ""
    if not domain:
        return False, "Set the primary domain first."
    return tls.issue(domain, cfg.get("email") or "", staging=staging)


def diagnostics() -> list[dict]:
    cfg = config_module.load()
    domain = cfg.get("domain") or ""
    checks = []
    if not domain:
        checks.append({"name": "Primary domain", "ok": False,
                       "detail": "not configured"})
        return checks
    dns = check_dns(domain)
    checks.append({"name": "DNS", "ok": dns["ok"], "detail": dns["detail"]})
    for item in check_connectivity(domain):
        checks.append({"name": f"TCP {item['port']}", "ok": item["ok"], "detail": item["detail"]})
    cert = certificate(domain)
    checks.append({"name": "Certificate",
                   "ok": cert["exists"] and cert["days"] > 0,
                   "detail": f"expires {cert['expires']} ({cert['days']} days)"
                   if cert["exists"] else "no certificate"})
    web = webserver.status()
    checks.append({"name": "Web server", "ok": web["state"] == "RUNNING",
                   "detail": web.get("detail", "")})
    return checks
