"""Share links and client configurations.

The links are built from the real server settings that the caller passes in.
Nothing here invents a port, a path or a host.
"""

import base64
import json
from urllib.parse import quote, urlencode


def _b64(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def _remark(name: str, protocol: str, host: str) -> str:
    return quote(f"{name}-{protocol.upper()}@{host}", safe="")


def _query(**values) -> str:
    clean = {k: v for k, v in values.items() if v not in (None, "")}
    return urlencode(clean, safe="/")


def vless_link(uuid: str, host: str, port: int, remark: str = "", path: str = "/",
               sni: str = "", tls: bool = True, transport: str = "ws",
               service_name: str = "", flow: str = "", fingerprint: str = "chrome",
               alpn: str = "") -> str:
    if not uuid or not host:
        raise ValueError("A VLESS link needs a UUID and a host.")
    params = {
        "encryption": "none",
        "security": "tls" if tls else "none",
        "type": transport,
    }
    if tls:
        params["sni"] = sni or host
        if fingerprint:
            params["fp"] = fingerprint
        if alpn:
            params["alpn"] = alpn
    if transport == "ws":
        params["path"] = path or "/"
        params["host"] = sni or host
    elif transport == "grpc":
        params["serviceName"] = service_name or "grpc"
        params["mode"] = "gun"
    if flow:
        params["flow"] = flow
    return f"vless://{uuid}@{host}:{port}?{_query(**params)}#{_remark(remark, 'vless', host)}"


def vmess_link(uuid: str, host: str, port: int, remark: str = "", path: str = "/",
               sni: str = "", tls: bool = True, transport: str = "ws",
               alter_id: int = 0) -> str:
    if not uuid or not host:
        raise ValueError("A VMess link needs a UUID and a host.")
    payload = {
        "v": "2",
        "ps": f"{remark}-VMESS@{host}",
        "add": host,
        "port": str(port),
        "id": uuid,
        "aid": str(alter_id),
        "scy": "auto",
        "net": transport,
        "type": "none",
        "host": sni or host if transport == "ws" else "",
        "path": path if transport == "ws" else "",
        "tls": "tls" if tls else "",
        "sni": sni or host if tls else "",
        "alpn": "",
        "fp": "chrome" if tls else "",
    }
    return "vmess://" + base64.b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()


def trojan_link(password: str, host: str, port: int, remark: str = "", path: str = "/",
                sni: str = "", tls: bool = True, transport: str = "ws") -> str:
    if not password or not host:
        raise ValueError("A Trojan link needs a password and a host.")
    params = {"security": "tls" if tls else "none", "type": transport}
    if tls:
        params["sni"] = sni or host
        params["fp"] = "chrome"
    if transport == "ws":
        params["path"] = path or "/"
        params["host"] = sni or host
    return f"trojan://{quote(password, safe='')}@{host}:{port}?{_query(**params)}#{_remark(remark, 'trojan', host)}"


def shadowsocks_link(method: str, password: str, host: str, port: int, remark: str = "") -> str:
    if not method or not password or not host:
        raise ValueError("A Shadowsocks link needs a method, a password and a host.")
    userinfo = _b64(f"{method}:{password}")
    return f"ss://{userinfo}@{host}:{port}#{_remark(remark, 'ss', host)}"


# -- client configuration ---------------------------------------------------

def client_config(protocol: str, host: str, port: int, uuid: str = "", password: str = "",
                  path: str = "/", sni: str = "", tls: bool = True, transport: str = "ws",
                  service_name: str = "", method: str = "2022-blake3-aes-128-gcm") -> dict:
    """A complete Xray client config with SOCKS and HTTP inbounds."""
    stream = {"network": transport}
    if transport == "ws":
        stream["security"] = "tls" if tls else "none"
        stream["wsSettings"] = {"path": path or "/", "headers": {"Host": sni or host}}
    elif transport == "grpc":
        stream["security"] = "tls" if tls else "none"
        stream["grpcSettings"] = {"serviceName": service_name or "grpc"}
    if tls:
        stream["tlsSettings"] = {"serverName": sni or host, "fingerprint": "chrome"}

    if protocol == "vless":
        outbound = {
            "protocol": "vless",
            "settings": {"vnext": [{"address": host, "port": int(port),
                                     "users": [{"id": uuid, "encryption": "none"}]}]},
            "streamSettings": stream,
        }
    elif protocol == "vmess":
        outbound = {
            "protocol": "vmess",
            "settings": {"vnext": [{"address": host, "port": int(port),
                                     "users": [{"id": uuid, "alterId": 0,
                                                "security": "auto"}]}]},
            "streamSettings": stream,
        }
    elif protocol == "trojan":
        outbound = {
            "protocol": "trojan",
            "settings": {"servers": [{"address": host, "port": int(port),
                                       "password": password}]},
            "streamSettings": stream,
        }
    elif protocol == "shadowsocks":
        outbound = {
            "protocol": "shadowsocks",
            "settings": {"servers": [{"address": host, "port": int(port),
                                       "method": method, "password": password}]},
        }
    else:
        raise ValueError(f"Cannot build a client config for {protocol}")

    outbound["tag"] = "proxy"
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks", "listen": "127.0.0.1", "port": 10808,
             "protocol": "socks", "settings": {"udp": True}},
            {"tag": "http", "listen": "127.0.0.1", "port": 10809, "protocol": "http"},
        ],
        "outbounds": [outbound, {"protocol": "freedom", "tag": "direct"}],
    }


def client_config_text(**kwargs) -> str:
    return json.dumps(client_config(**kwargs), indent=2)


def connection_block(rows: list[tuple[str, str]]) -> list[str]:
    """Format key/value rows for a connection card."""
    width = max((len(key) for key, _ in rows), default=0)
    return [f"{key.ljust(width)} : {value}" for key, value in rows]
