"""Cloudflare DNS through the API.

The token is stored in /etc/deizzen-veltrix/cloudflare.ini with mode 600.
It is never printed and never written to a log.
"""

import json

from core import config as config_module
from core import paths
from core.log import audit
from core.run import run, which

API = "https://api.cloudflare.com/client/v4"


def token() -> str:
    try:
        text = paths.CLOUDFLARE_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    for line in text.splitlines():
        if line.startswith("dns_cloudflare_api_token"):
            return line.split("=", 1)[1].strip().strip('"')
        if line and "=" not in line:
            return line.strip()
    return ""


def save_token(value: str) -> tuple[bool, str]:
    value = (value or "").strip()
    if not value:
        return False, "The token is empty."
    try:
        paths.CLOUDFLARE_FILE.parent.mkdir(parents=True, exist_ok=True)
        paths.CLOUDFLARE_FILE.write_text(f"dns_cloudflare_api_token = {value}\n", encoding="utf-8")
        paths.CLOUDFLARE_FILE.chmod(0o600)
    except OSError as exc:
        return False, f"Cannot save the token: {exc}"
    if not which("curl"):
        return True, "Token saved. curl is missing, so it was not tested."
    ok, message = verify()
    if ok:
        config_module.load().set("cloudflare.enabled", True)
        config_module.load().save()
    audit("cloudflare", "save_token", "ok" if ok else "fail", message[:120])
    return ok, message


def _call(method: str, endpoint: str, body: dict | None = None) -> tuple[bool, dict]:
    if not which("curl"):
        return False, {"error": "curl is not installed"}
    key = token()
    if not key:
        return False, {"error": "no API token is saved"}
    argv = ["curl", "-sS", "--max-time", "20", "-X", method,
            f"{API}{endpoint}",
            "-H", f"Authorization: Bearer {key}",
            "-H", "Content-Type: application/json"]
    if body is not None:
        argv += ["--data", json.dumps(body)]
    result = run(argv, timeout=30)
    if not result.ok:
        return False, {"error": (result.err or "the request failed").strip()}
    try:
        payload = json.loads(result.out)
    except json.JSONDecodeError:
        return False, {"error": "the answer was not JSON"}
    return bool(payload.get("success")), payload


def verify() -> tuple[bool, str]:
    ok, payload = _call("GET", "/user/tokens/verify")
    if ok:
        return True, "The Cloudflare token is valid."
    errors = payload.get("errors") or [{}]
    return False, f"Cloudflare rejected the token: {errors[0].get('message', 'unknown error')}"


def zone_id(domain: str) -> tuple[str, str]:
    """Find the zone for a domain by trying the name and its parents."""
    parts = domain.split(".")
    for index in range(len(parts) - 1):
        candidate = ".".join(parts[index:])
        ok, payload = _call("GET", f"/zones?name={candidate}")
        if ok and payload.get("result"):
            return payload["result"][0]["id"], candidate
    return "", ""


def upsert_a_record(domain: str, ip: str, proxied: bool = False,
                    create_only: bool = False) -> tuple[bool, str]:
    zone, zone_name = zone_id(domain)
    if not zone:
        return False, f"No Cloudflare zone was found for {domain}."
    name = domain
    ok, payload = _call("GET", f"/zones/{zone}/dns_records?type=A&name={name}")
    if not ok:
        return False, "The DNS record list could not be read."
    records = payload.get("result") or []
    body = {"type": "A", "name": name, "content": ip, "ttl": 120, "proxied": bool(proxied)}
    if records:
        if create_only:
            return True, f"{name} already has an A record."
        record_id = records[0]["id"]
        ok, payload = _call("PUT", f"/zones/{zone}/dns_records/{record_id}", body)
        action = "updated"
    else:
        ok, payload = _call("POST", f"/zones/{zone}/dns_records", body)
        action = "created"
    if not ok:
        errors = (payload.get("errors") or [{}])[0]
        return False, f"Cloudflare refused the record: {errors.get('message', 'unknown error')}"
    audit("cloudflare", "upsert_a", "ok" if ok else "fail", f"{name} -> {ip} ({action})")
    return True, f"A record {name} -> {ip} {action} in zone {zone_name}."


def list_records(domain: str) -> tuple[bool, list]:
    zone, _ = zone_id(domain)
    if not zone:
        return False, []
    ok, payload = _call("GET", f"/zones/{zone}/dns_records?per_page=100")
    return ok, payload.get("result") or [] if ok else []
