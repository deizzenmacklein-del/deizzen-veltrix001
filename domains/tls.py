"""TLS certificates with Certbot.

A certificate is only requested after the domain really resolves to this
server. The DNS check happens first, on purpose.
"""

import re
import socket
import time

from core import config as config_module
from core import paths
from core.log import audit
from core.run import run, which
from domains import cloudflare


def certbot_installed() -> bool:
    return bool(which("certbot"))


def install_certbot() -> tuple[bool, str]:
    if certbot_installed():
        return True, "Certbot is already installed."
    if not which("apt-get"):
        return False, "apt-get is not available."
    result = run(["apt-get", "install", "-y", "-qq", "certbot"], timeout=600)
    if result.ok:
        return True, "Certbot installed."
    return False, (result.err or result.out).strip()


def resolves_to_this_server(domain: str) -> tuple[bool, str]:
    from monitoring import metrics

    own_ip = metrics.public_ip()
    try:
        addresses = {info[4][0] for info in socket.getaddrinfo(domain, None)}
    except socket.gaierror as exc:
        return False, f"{domain} does not resolve: {exc}"
    if not own_ip:
        return True, f"{domain} resolves to {', '.join(sorted(addresses))}. The server IP is unknown."
    if own_ip in addresses:
        return True, f"{domain} points to this server ({own_ip})."
    return False, (f"{domain} points to {', '.join(sorted(addresses))}, not to this server "
                   f"({own_ip}). Fix DNS before you ask for a certificate.")


def certificate_info(domain: str) -> dict:
    path = f"/etc/letsencrypt/live/{domain}/fullchain.pem"
    info = {"domain": domain, "path": path, "exists": False, "expires": "", "days": 0,
            "issuer": ""}
    if not which("openssl"):
        return info
    import os

    if not os.path.exists(path):
        return info
    result = run(["openssl", "x509", "-in", path, "-noout", "-enddate", "-issuer"], timeout=30)
    if not result.ok:
        return info
    info["exists"] = True
    for line in result.out.splitlines():
        if line.startswith("notAfter="):
            stamp = line.split("=", 1)[1]
            parsed = run(["date", "-d", stamp, "+%s"], timeout=10)
            if parsed.ok and parsed.out.strip().isdigit():
                epoch = int(parsed.out.strip())
                info["days"] = int((epoch - time.time()) // 86400)
                info["expires"] = time.strftime("%Y-%m-%d", time.localtime(epoch))
        if line.startswith("issuer="):
            match = re.search(r"O\s*=\s*([^,]+)", line)
            info["issuer"] = match.group(1).strip() if match else line[:60]
    return info


def issue(domain: str, email: str = "", method: str = "auto",
          staging: bool = False) -> tuple[bool, str]:
    if not certbot_installed():
        ok, message = install_certbot()
        if not ok:
            return False, message
    resolves, detail = resolves_to_this_server(domain)
    if not resolves:
        return False, detail

    cfg = config_module.load()
    email = email or cfg.get("email") or ""
    if not email:
        return False, "An email address is needed for Let's Encrypt."

    argv = ["certbot", "certonly", "--non-interactive", "--agree-tos",
            "-m", email, "-d", domain]
    if staging:
        argv.append("--staging")

    use_cloudflare = bool(cfg.get("cloudflare.enabled") and cloudflare.token())
    if method == "auto":
        method = "cloudflare" if use_cloudflare else "webroot"

    if method == "cloudflare":
        plugin = run(["certbot", "plugins"], timeout=40)
        if "dns-cloudflare" not in (plugin.out or ""):
            install = run(["apt-get", "install", "-y", "-qq",
                           "python3-certbot-dns-cloudflare"], timeout=600)
            if not install.ok:
                return False, "The Cloudflare DNS plugin is missing and could not be installed."
        argv += ["--dns-cloudflare", "--dns-cloudflare-credentials",
                 str(paths.CLOUDFLARE_FILE),
                 "--dns-cloudflare-propagation-seconds", "30"]
    elif method == "nginx" and which("nginx"):
        argv += ["--nginx", "--redirect"]
    else:
        webroot = "/var/www/veltrix"
        argv += ["--webroot", "-w", webroot]

    result = run(argv, timeout=600)
    if result.ok:
        audit("tls", "issue", "ok", domain)
        return True, f"Certificate issued for {domain}."
    text = (result.err or result.out).strip().splitlines()
    audit("tls", "issue", "fail", domain)
    return False, "Certbot failed: " + (text[-1] if text else "unknown error")


def renew_all(dry_run: bool = False) -> tuple[bool, str]:
    if not certbot_installed():
        return False, "Certbot is not installed."
    argv = ["certbot", "renew", "--non-interactive"]
    if dry_run:
        argv.append("--dry-run")
    result = run(argv, timeout=900)
    return result.ok, (result.out or result.err).strip()[-500:]


def list_certificates() -> list[dict]:
    if not certbot_installed():
        return []
    result = run(["certbot", "certificates"], timeout=60)
    if not result.ok:
        return []
    out = []
    for block in result.out.split("Certificate Name:"):
        domain_match = re.search(r"Domains:\s*(.+)", block)
        expiry_match = re.search(r"Expiry Date:\s*(.+)", block)
        if domain_match:
            out.append({"domains": domain_match.group(1).strip(),
                        "expiry": expiry_match.group(1).strip() if expiry_match else "?"})
    return out


def auto_renew_status() -> dict:
    unit = "certbot.timer"
    from core import service

    return {"unit": unit, "active": service.is_active(unit), "enabled": service.is_enabled(unit)}
