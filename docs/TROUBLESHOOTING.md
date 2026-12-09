# Troubleshooting

## The menu says a service is NOT INSTALLED

That is the truth, not a bug. The check looks for a systemd unit. Install the
piece from `Protocol Management → Install Protocol`.

## A service is STOPPED or ERROR

```bash
systemctl status <unit>
journalctl -u <unit> -n 50 --no-pager
```

Menu: `15. Logs & Diagnostics → Service Failure Report`.

## SSH WebSocket does not connect

1. `21. More Options → WebSocket Handshake Tester`. It opens a real WebSocket
   and reads the SSH banner through the bridge.
2. If the handshake fails, check the unit:

```bash
systemctl status veltrix-ws
journalctl -u veltrix-ws -n 30 --no-pager
ss -lntp | grep 10015
```

3. If the bridge is fine but the client fails, the web server route is wrong.
   Check the payload path against the Nginx location:

```bash
grep -n "location" /etc/nginx/sites-available/veltrix-*.conf
```

The payload path and the location must match exactly.

## HTTP Custom connects but drops

- Use the payload from the account card. It contains the real host and path.
- The WebSocket port in the card is the public port (80 or 443), not 10015.
- `Host` in the payload must be the domain, not the IP, when a domain is set.

## A certificate was not issued

Certbot is only called when the domain resolves to this server. Check:

```bash
dig +short vpn.example.com
curl -4 https://api.ipify.org
```

If the two differ, fix DNS first. Use the Cloudflare DNS method when the A
record is proxied.

## VLESS or VMess works, Trojan does not

Check the password in the account card and in the Xray config:

```bash
grep -o '"password": "[^"]*"' /usr/local/etc/xray/config.json
```

The share link encodes the password. A space is `%20`.

## Uppercase SSH names fail

The backend tries `useradd --badname` when the system rejects the name.
Check that the user really exists:

```bash
getent passwd Deizzen
```

If the user exists but login fails, the password was not set:

```bash
sudo passwd Deizzen
```

## Per-user SSH traffic shows nothing

This is expected. The kernel counters do not give per-user bytes. The menu
says so. Xray traffic per account is measured and shown.
