"""Account lifecycle across the database, Linux and Xray.

Every create, renew, disable, enable and delete goes through this class, so
the database can never claim an account that the service does not have.
"""

import secrets
import time
import uuid as uuid_module

from core import config as config_module
from core.log import audit, get
from monitoring import metrics
from protocols import links, xray
from ssh import message as message_module
from ssh import users as ssh_users

from .store import Account, AccountError, AccountStore, PROTOCOL_LABELS, validate_username

log = get("accounts")

XRAY_PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks")


def new_uuid() -> str:
    return str(uuid_module.uuid4())


def new_password(length: int = 16) -> str:
    alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def new_ss_key(method: str) -> str:
    import base64

    if method.startswith("2022-"):
        size = 16 if "128" in method else 32
        return base64.b64encode(secrets.token_bytes(size)).decode()
    return new_password(20)


def public_host() -> tuple[str, bool]:
    """Return (host, tls_ready). The domain is used only when it is set."""
    cfg = config_module.load()
    domain = (cfg.get("domain") or "").strip()
    if domain:
        return domain, True
    ip = metrics.public_ip() or metrics.local_ipv4()
    return ip, False


def http_payload(host: str, path: str = "/") -> str:
    return (f"GET {path or '/'} HTTP/1.1[crlf]"
            f"Host: {host}[crlf]"
            "Upgrade: websocket[crlf]"
            "Connection: Upgrade[crlf][crlf]")


def ws_public_port(tls: bool) -> int:
    cfg = config_module.load()
    explicit = cfg.get("ssh_ws.public_port")
    if explicit:
        return int(explicit)
    return 443 if tls else 80


class Manager:
    def __init__(self, store: AccountStore | None = None, cfg=None):
        self.store = store or AccountStore()
        self.cfg = cfg or config_module.load()

    # -- SSH ---------------------------------------------------------------
    def create_ssh(self, username: str, password: str, days: int,
                   quota_gb: int = 0, note: str = "") -> dict:
        username = validate_username("ssh", username)
        if self.store.username_in_use(username, "ssh"):
            raise AccountError(f"An SSH account named '{username}' already exists.")
        expiry = _epoch_from_days(days)
        if not self.cfg.get("ssh.password_auth", True):
            raise AccountError("Password login is disabled in the SSH settings.")

        # The Linux user first: if useradd fails, nothing is written anywhere.
        user = ssh_users.create(username, password, expiry,
                                shell=self.cfg.get("ssh.shell", "/bin/bash"))
        try:
            account = self.store.create("ssh", username, secret=password, expiry=expiry,
                                        note=note, quota=int(quota_gb or 0))
        except AccountError:
            ssh_users.delete(username)
            raise
        except Exception:
            ssh_users.delete(username)
            raise

        ssh_users.apply_session_policy(int(self.cfg.get("ssh.per_account_sessions", 1) or 1))
        audit("accounts", "create_ssh", "ok", username)
        return {"account": account, "user": user}

    def change_ssh_password(self, username: str, password: str) -> Account:
        account = self._require("ssh", username)
        ssh_users.set_password(username, password)
        return self.store.update(account, secret=password)

    def set_ssh_shell(self, username: str, shell: str) -> Account:
        account = self._require("ssh", username)
        from core.run import run

        result = run(["usermod", "-s", shell, username])
        if not result.ok:
            raise AccountError((result.err or result.out).strip())
        return self.store.update(account, note=account.note)

    # -- Xray protocols ----------------------------------------------------
    def create_protocol(self, protocol: str, username: str, days: int,
                        quota_gb: int = 0, note: str = "") -> dict:
        if protocol not in XRAY_PROTOCOLS:
            raise AccountError(f"Unsupported protocol: {protocol}")
        validate_username(protocol, username)
        if self.store.username_in_use(username, protocol):
            raise AccountError(
                f"A {PROTOCOL_LABELS[protocol]} account named '{username}' already exists.")
        if not xray.installed():
            raise AccountError("Xray is not installed. Install it from Protocol Management.")
        settings = self.cfg.protocols().get(_config_key(protocol), {}) or {}
        if not settings.get("enabled"):
            raise AccountError(
                f"{PROTOCOL_LABELS[protocol]} is switched off. Enable it first.")

        expiry = _epoch_from_days(days)
        secret = ""
        account_uuid = ""
        if protocol in ("vless", "vmess"):
            account_uuid = new_uuid()
        elif protocol == "trojan":
            secret = new_password(20)
        elif protocol == "shadowsocks":
            secret = new_ss_key(settings.get("method", "aes-256-gcm"))

        account = self.store.create(protocol, username, secret=secret, uuid=account_uuid,
                                    expiry=expiry, note=note, quota=int(quota_gb or 0))
        ok, text = xray.rebuild()
        if not ok:
            self.store.delete(account)
            xray.rebuild()
            raise AccountError(f"The account was rolled back. Xray said: {text}")
        audit("accounts", f"create_{protocol}", "ok", username)
        return {"account": account, "xray": text}

    # -- shared lifecycle --------------------------------------------------
    def renew(self, protocol: str, username: str, days: int) -> Account:
        account = self._require(protocol, username)
        expiry = _epoch_from_days(days)
        account = self.store.renew(account, expiry)
        if protocol == "ssh":
            ssh_users.set_expiry(username, expiry)
        else:
            xray.rebuild()
        audit("accounts", "renew", "ok", f"{protocol}:{username} -> {days}d")
        return account

    def set_expiry(self, protocol: str, username: str, expiry: int) -> Account:
        account = self._require(protocol, username)
        account = self.store.update(account, expiry=expiry, status="active")
        if protocol == "ssh":
            ssh_users.set_expiry(username, expiry)
        else:
            xray.rebuild()
        return account

    def disable(self, protocol: str, username: str) -> Account:
        account = self._require(protocol, username)
        if protocol == "ssh":
            ssh_users.lock(username)
            ssh_users.kill_sessions(username)
        account = self.store.set_status(account, "disabled")
        if protocol in XRAY_PROTOCOLS:
            ok, text = xray.rebuild()
            if not ok:
                raise AccountError(f"Xray did not accept the change: {text}")
        audit("accounts", "disable", "ok", f"{protocol}:{username}")
        return account

    def enable(self, protocol: str, username: str) -> Account:
        account = self._require(protocol, username)
        if protocol == "ssh":
            ssh_users.unlock(username)
            ssh_users.set_expiry(username, account.expiry)
        account = self.store.set_status(account, "active")
        if protocol in XRAY_PROTOCOLS:
            ok, text = xray.rebuild()
            if not ok:
                raise AccountError(f"Xray did not accept the change: {text}")
        audit("accounts", "enable", "ok", f"{protocol}:{username}")
        return account

    def delete(self, protocol: str, username: str) -> None:
        account = self._require(protocol, username)
        if protocol == "ssh":
            ssh_users.delete(username)
        self.store.delete(account)
        if protocol in XRAY_PROTOCOLS:
            ok, text = xray.rebuild()
            if not ok:
                raise AccountError(f"The account was removed, but Xray said: {text}")
        audit("accounts", "delete", "ok", f"{protocol}:{username}")

    def set_quota(self, protocol: str, username: str, quota_gb: int) -> Account:
        account = self._require(protocol, username)
        return self.store.update(account, quota=max(0, int(quota_gb)))

    def _require(self, protocol: str, username: str) -> Account:
        account = self.store.get(protocol, username)
        if account is None:
            raise AccountError(f"No {PROTOCOL_LABELS.get(protocol, protocol)} account "
                               f"named '{username}'.")
        return account

    # -- presentation ------------------------------------------------------
    def ssh_card(self, account: Account, show_prompt: dict | None = None) -> list[str]:
        host, tls = public_host()
        cfg = self.cfg
        ip = metrics.public_ip() or metrics.local_ipv4() or "unknown"
        ws = cfg.get("ssh_ws", {}) or {}
        days = _days_from_epoch(account.expiry)
        quota_text = _quota_text(account.quota)
        lines: list[str] = []

        if show_prompt:
            lines += [
                "SSH  Account",
                f"Username : {show_prompt.get('username', account.username)}",
                f"Password : {show_prompt.get('password', account.secret)}",
                f"Expired (days): {show_prompt.get('days', days)}",
                f"Bandwidth quota (GB, lifetime; 0 = unlimited): "
                f"{show_prompt.get('quota', int(account.quota or 0))}",
                "",
                f"Expires on: {account.expiry_text}  |  Lifetime quota: {quota_text}",
                "Creating this protocol only; no other protocol will be added.",
                "",
            ]
        lines += [
            f"Username : {account.username}",
            f"Password : {account.secret}",
            f"Expired On : {account.expiry_text}",
            f"Bandwidth quota : {quota_text}",
            "━" * 35,
            f"IP Address : {ip}",
            f"Host : {host if cfg.get('domain') else ip + '  (no domain configured)'}",
        ]
        if ws.get("enabled", True):
            port = ws_public_port(tls)
            path = ws.get("path", "/")
            lines.append(f"SSH-WS : {port}")
            lines.append("━" * 35)
            from protocols import wsbridge

            health = wsbridge.service_status(cfg)
            if health["state"] == "RUNNING":
                lines += [
                    "Payload (copy into HTTP Custom) :",
                    http_payload(host if cfg.get("domain") else ip, path),
                    "",
                    f"WebSocket path: {path}    Bridge: {health['state']}",
                ]
            else:
                lines += [
                    "Payload (copy into HTTP Custom) :",
                    http_payload(host if cfg.get("domain") else ip, path),
                    "",
                    f"WebSocket bridge state: {health['state']}. The payload works only "
                    "after the bridge is running.",
                ]
        else:
            lines.append("WebSocket : NOT CONFIGURED")
        lines.append("━" * 35)
        lines += [
            "SSH command : ssh {}@{} -p {}".format(account.username, host if cfg.get("domain") else ip,
                                                   cfg.get("ssh.port", 22)),
        ]
        return lines

    def protocol_card(self, account: Account) -> list[str]:
        host, tls = public_host()
        cfg = self.cfg
        key = _config_key(account.protocol)
        settings = cfg.protocols().get(key, {}) or {}
        path = settings.get("path", "/")
        port = int(settings.get("port", 0))
        sni = host
        link = ""
        client = {}
        transport = "grpc" if key == "vless_grpc" else "ws"
        service_name = settings.get("service", "")

        if account.protocol == "vless":
            link = links.vless_link(account.uuid, host, ws_public_port(tls), account.username,
                                    path=path, sni=sni, tls=tls, transport=transport,
                                    service_name=service_name)
            client = links.client_config("vless", host, ws_public_port(tls), uuid=account.uuid,
                                         path=path, sni=sni, tls=tls, transport=transport,
                                         service_name=service_name)
        elif account.protocol == "vmess":
            link = links.vmess_link(account.uuid, host, ws_public_port(tls), account.username,
                                    path=path, sni=sni, tls=tls)
            client = links.client_config("vmess", host, ws_public_port(tls), uuid=account.uuid,
                                         path=path, sni=sni, tls=tls)
        elif account.protocol == "trojan":
            link = links.trojan_link(account.secret, host, ws_public_port(tls), account.username,
                                     path=path, sni=sni, tls=tls)
            client = links.client_config("trojan", host, ws_public_port(tls),
                                         password=account.secret, path=path, sni=sni, tls=tls)
        elif account.protocol == "shadowsocks":
            method = settings.get("method", "aes-256-gcm")
            link = links.shadowsocks_link(method, account.secret, host, port, account.username)
            client = links.client_config("shadowsocks", host, port, password=account.secret,
                                         method=method)

        import json

        return [
            "DEIZZEN VELTRIX",
            f"{PROTOCOL_LABELS[account.protocol]} ACCOUNT",
            "",
            f"Server       : {cfg.get('domain') or host}",
            f"Domain       : {cfg.get('domain') or '(not configured)'}",
            f"Port         : {ws_public_port(tls) if account.protocol != 'shadowsocks' else port}",
            f"Username     : {account.username}",
            f"Expiry       : {account.expiry_text}",
            f"UUID         : {account.uuid or '-'}",
            f"Password     : {account.secret if account.protocol in ('trojan', 'shadowsocks') else '-'}",
            f"Protocol     : {account.protocol}",
            f"Transport    : {transport if account.protocol != 'shadowsocks' else 'tcp'}",
            f"TLS Status   : {'ON' if tls else 'OFF (no domain)'}",
            f"WebSocket Path: {path if account.protocol != 'shadowsocks' else '-'}",
            f"SNI          : {sni}",
            "",
            "CONNECTION LINK:",
            link,
            "",
            "CLIENT CONFIGURATION:",
            json.dumps(client, indent=2),
        ]


# -- helpers ----------------------------------------------------------------

def _config_key(protocol: str) -> str:
    return {
        "vless": "vless_ws",
        "vmess": "vmess_ws",
        "trojan": "trojan_ws",
        "shadowsocks": "shadowsocks",
    }.get(protocol, protocol)


def _epoch_from_days(days: int) -> int:
    days = int(days)
    if days <= 0:
        return 0
    return int(time.time()) + days * 86400


def _days_from_epoch(epoch: int) -> int:
    if not epoch:
        return 0
    return max(0, int((epoch - time.time()) // 86400))


def _quota_text(quota_gb: int) -> str:
    return "Unlimited" if not quota_gb else f"{int(quota_gb)} GB"
