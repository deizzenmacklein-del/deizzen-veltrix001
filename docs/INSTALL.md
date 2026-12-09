# Installation

## Requirements

- Ubuntu Server 22.04 or 24.04, x86_64 or aarch64.
- Root access, or a sudo account.
- systemd running (PID 1 is systemd).
- 1 GB RAM and 5 GB free disk is enough for the menu and Xray.
- A domain name is optional. Without it, links use the server IP and TLS stays off.

## Install

```bash
cd ~/DEIZZEN-VELTRIX && sudo bash install.sh
```

The installer asks four questions. Empty answers are accepted.

| Question | Default | Meaning |
|---|---|---|
| Primary domain | empty | Used in links, vhost and TLS. An IP is never used as a domain. |
| Contact email | empty | For Let's Encrypt. |
| Web server | nginx | `nginx`, `apache`, `caddy` or `none`. |
| Install Xray now | yes | Downloads the official release. |
| SSH WebSocket bridge | yes | Installs the `veltrix-ws` unit. |

Non-interactive install:

```bash
sudo VELTRIX_YES=1 VELTRIX_DOMAIN=vpn.example.com VELTRIX_EMAIL=me@example.com \
     VELTRIX_WEB=nginx VELTRIX_INSTALL_XRAY=yes bash install.sh
```

The installer is idempotent. A second run rewrites the files and the units, and
does not create duplicate services.

## After installation

```bash
sudo veltrix            # dashboard and menu
sudo veltrix status     # dashboard only
sudo veltrix health     # run the checks
```

First steps in the menu:

1. `17. System Settings` → set the domain and email if you skipped them.
2. `7. Domain & Subdomain Management` → configure the web server and the certificate.
3. `18. Server Message` → the text shown after a connection.
4. `1. SSH Account Management` → create the first account.

## What the installer does not do

- It does not change the SSH port. Use `SSH Account Management → SSH Port Management`.
- It does not enable a firewall. Use `Security Management → Firewall`.
- It does not delete any existing web server site.
- Apache cannot proxy gRPC. Use Nginx if you want VLESS gRPC.
