# DEIZZEN VELTRIX

A VPS management system for Ubuntu 22.04 and 24.04. It runs a blue terminal
dashboard and a numbered menu. Every menu entry has a real backend.

```
+--------------------------------------------------------------------------------+
|                                 DEIZZEN VELTRIX                                |
|                               VPS MANAGEMENT SYSTEM                            |
+--------------------------------------------------------------------------------+
| A. SERVER INFORMATION                                                          |
|   OS                Ubuntu 24.04.5 LTS                                         |
|   Primary domain    vpn.example.com                                            |
|   Public IPv4       203.0.113.10                                               |
| B. SYSTEM PERFORMANCE                                                          |
|   RAM   [#########.......................]  31.4%                              |
| D. NETWORK          Today 1.2 GB   This month 14.8 GB                          |
| E. SERVICES AND PROTOCOLS                                                      |
|   SSH               RUNNING     3                                              |
|   SSH-WebSocket     RUNNING                                                    |
|   VLESS             RUNNING     4                                              |
| F. SERVER CAPABILITY                                                           |
+--------------------------------------------------------------------------------+
```

## Install

```bash
cd ~/DEIZZEN-VELTRIX && sudo bash install.sh
```

Then:

```bash
sudo veltrix           # dashboard and menu
sudo veltrix status    # dashboard only
```

## What it manages

| Area | Real behaviour |
|---|---|
| SSH accounts | Real Linux users, mixed-case names, no password rules, expiry, lock, unlock, renew, delete |
| One session per account | `pam_limits maxlogins`, written per account |
| SSH over WebSocket | RFC 6455 bridge to sshd, managed by `veltrix-ws`, tested with a real handshake |
| HTTP Custom payload | Built from the real host and the real path |
| VLESS, VMess, Trojan | Real Xray inbounds on loopback, Nginx or Caddy in front for TLS |
| Shadowsocks | Real Xray inbound, one password per account |
| Xray | Discovery of the real binary, config and unit; validate, apply, roll back |
| Domains | Primary domain, subdomains, DNS check, Nginx/Apache/Caddy vhost, Certbot |
| Traffic | Interface counters for the server, Xray stats API per account |
| Online users | utmp plus the process table, per-inbound connection counts |
| Expiry engine | systemd timer, catches up after a reboot |
| Backups | tar.gz with SHA-256, restore keeps the current state first |
| Server message | Banner text shown by every SSH client, plus a login script |

## The account card

```
SSH  Account
Username : Deizzen
Password : 1234
Expired (days): 30
Bandwidth quota (GB, lifetime; 0 = unlimited): 0

Expires on: 2027-01-01  |  Lifetime quota: Unlimited
Creating this protocol only; no other protocol will be added.

Username : Deizzen
Password : 1234
Expired On : 2027-01-01
Bandwidth quota : Unlimited
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
IP Address : 203.0.113.10
Host : vpn.example.com
SSH-WS : 80
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Payload (copy into HTTP Custom) :
GET /sshws HTTP/1.1[crlf]Host: vpn.example.com[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SSH command : ssh Deizzen@vpn.example.com -p 22
```

The host is the configured domain. When no domain is set the card says
`no domain configured` and uses the IP, so an IP is never presented as a
domain.

## Server message

`18. Server Message (login text)` writes one text to two places:

1. The sshd banner file. It is sent before authentication, so HTTP Custom,
   HTTP Injector, Dark Tunnel, OpenSSH and Dropbear all show it.
2. A shell start-up script, with the account name, the server and the date.

Placeholders: `{domain}` `{ip}` `{hostname}` `{date}` `{user}`.
`{user}` is filled at login.

## Menu

```
 1. SSH Account Management          20. Advanced Management
 2. VLESS Account Management        21. Payload Generator Studio
 3. VMess Account Management        22. Linux Administration Center
 4. Trojan Account Management       23. Reverse Proxy & Gateway
 5. Shadowsocks Management          24. Application Deployment Center
 6. Protocol Management             25. Multi-Server Management
 7. Domain & Subdomain Management   26. API & Integration Center
 8. Traffic & Bandwidth             27. Database Management Center
 9. Online Users & Connections      28. Configuration & Template Center
10. Server Management               29. Reseller & Delegated Administration
11. Security Management             30. Service Plans & Packages Center
12. Backup & Recovery               31. License & System Identity Center
13. DNS Management                  32. Maintenance & Announcement Center
14. Installation & Maintenance      33. Version & Release Management
15. Logs & Diagnostics              34. Automation Center
16. Notifications & Reports         35. Service Control Center
17. System Settings                 36. Administrator Management
18. Server Message (login text)     37. Reports & Statistics
19. Update & Upgrade                38. Uninstall & Cleanup
     S. Search the menu   R. Refresh the dashboard   0. Exit
```

## Paths

| Path | Content |
|---|---|
| `/opt/deizzen-veltrix` | Code |
| `/etc/deizzen-veltrix/config.json` | Settings, mode 600 |
| `/etc/deizzen-veltrix/veltrix.db` | Accounts, traffic, events, domains |
| `/etc/deizzen-veltrix/banner.txt` | Rendered server message |
| `/etc/deizzen-veltrix/backups` | Backups and Xray config history |
| `/var/log/deizzen-veltrix/` | Application, audit, Xray logs |
| `/usr/local/bin/veltrix` | Launcher |

## Default ports

| Service | Port |
|---|---|
| SSH | 22 |
| Dropbear | 143 |
| Stunnel | 777 |
| SSH-WebSocket (loopback) | 10015 |
| SSH-WebSocket (public, through Nginx) | 80 / 443 |
| VLESS WebSocket | 10001 |
| VMess WebSocket | 10002 |
| Trojan WebSocket | 10003 |
| VLESS gRPC | 10004 |
| Shadowsocks | 10005 |
| Xray stats API (loopback) | 10085 |

## Tests

```bash
python3 -m unittest discover -s tests -t .     # unit and integration tests
python3 tests/live_xray.py /usr/local/bin/xray # real traffic through every protocol
sudo bash tests/vps_smoke.sh                   # on a real VPS
```

## New centres, in short

| Centre | What works | Note |
|---|---|---|
| Payload Studio | 10 request builders, validation, save, export, real test against your own host only | It refuses a foreign host on purpose |
| Linux Admin | kernel, packages, swap, mounts, time, sysctl, limits, cron, report | Real `apt`, `swapoff`, `sysctl` and `/etc/cron.d` |
| Reverse Proxy | targets stored in the database, Nginx or Apache block, validate, health, logs | Owns only its marked block |
| App Deployment | one systemd unit per app, start, stop, logs, health, remove | Static, Node, Python, PHP, Java |
| Multi-Server | register by SSH key, test, remote info, services, accounts, backup, groups | Key only, no stored password |
| API | read-only JSON endpoints, hashed tokens, 60 requests per minute | `docs/API.md` |
| Database | detect, create, drop, user, grant, dump, restore, optimise | Only for an engine that is installed |
| Templates | versioned store, diff, restore, import, export | Seeds from `templates/` |
| Reseller | owner records, account limits, assign, suspend disables their accounts | A reseller record is not a login |
| Packages | duration, sessions, quota, protocols, apply to an account | Unlimited bandwidth stays the default |
| Identity | system ID, license record with checksum, config export | Local record, never locks you out |
| Maintenance | maintenance page, announcement, schedule, history | SSH keeps working |
| Automation | eight tasks, one systemd timer each, run now, history | Persistent after reboot |
| Service Control | start, stop, restart, dependency check, failed recovery | Installed units only |
| Administrators | named accounts, PBKDF2, TOTP, history, root reset | `veltrix --no-login` for recovery |
| Reports | ten report sections, CSV and JSON export | Real data only |

## Honest limits

- Per-account SSH traffic is not measurable without extra kernel work. The menu
  shows the server total and says so.
- Connected devices are unique remote addresses. A carrier NAT hides them.
- Xray does not name the account of each live socket. Connection counts are per
  inbound; per-account traffic comes from the stats API.
- Apache cannot proxy gRPC. Use Nginx for VLESS gRPC.
- Shadowsocks 2022 methods accept one user per inbound in Xray, so this build
  uses `aes-256-gcm`.
- Xray 26 prints a deprecation warning for WebSocket and VMess. They still work.
- A reseller record does not create a second login. It tracks ownership and limits.
  Suspend disables their accounts, and that action is real.
- The license file is a local marker with a checksum. It is not copy protection
  and it never blocks the server.
- The API is read-only by design. It cannot create or delete an account.
- Application deployment writes a unit; it does not build or install your
  project dependencies.

## Recovery

See [docs/RECOVERY.md](docs/RECOVERY.md) and
[docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).
