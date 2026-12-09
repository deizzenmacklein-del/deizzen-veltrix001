# Changelog

## 1.1.4

### Fixed

- Dropbear showed NOT INSTALLED even after the install step said ok. On
  Ubuntu 24.04 the `dropbear-bin` package has no systemd unit, so
  `/etc/default/dropbear` was ignored and the daemon never started. Veltrix
  now writes its own `veltrix-dropbear` unit, creates the dropbear host
  keys, and stops any old dropbear process before starting. `update.sh`
  repair applies the same fix.
- SSH online counts were wrong: one login was counted as two sessions and
  two users, because the process scan counted the shell process and
  re-added sessions that `who -u` already listed. Only the session leader
  counts now, and a login in utmp is never added twice.
- Stunnel showed NOT INSTALLED. It now shows OPTIONAL when it is not
  installed.
- The dashboard version disagreed with the `VERSION` file (`1.1.2` vs
  `1.1.3`). The version now comes from one place.


## 1.1.3

### Changed

- Dropbear is installed and configured by default (port 143), so the dashboard
  no longer shows NOT INSTALLED for it.
- Shadowsocks is enabled by default (port 10005, aes-256-gcm). It was tested
  as working in the live Xray test.
- Cloudflare and Docker are optional services; the dashboard now shows
  OPTIONAL instead of NOT CONFIGURED / NOT INSTALLED.
- `update.sh` repair installs and configures Dropbear and enables Shadowsocks
  when they are missing.


## 1.1.2

### Fixed

- Xray still stopped at startup on the user VPS. The generated config set
  `log.error` to a file that did not exist, so Xray could not start and no
  inbound port opened (VLESS, VMess, Trojan show ERROR). The error log file
  is now created before every Xray start, made writable, and its directory
  made traversable. `update.sh` repair applies the same fix.


## 1.1.1

### Fixed

- The WebSocket bridge failed to start from its systemd unit.
  The main entry point treated the port in `--listen 127.0.0.1:10015` as a
  negative number and dropped it, so the run stopped with
  `argument --listen: expected one argument`. Subcommand arguments are now
  passed through unchanged.
- Xray could run but open no inbound ports. The official Xray unit runs as
  the `nobody` user, but the generated config and its directory were not
  readable by that user, and the error log was not writable. The config now
  stays `0644`, the directory becomes `0755`, and the error log becomes `0666`.
- A new regression test covers the bridge startup path.


## 1.1.0

### Added

- Thirteen new centres: Payload Generator Studio, Linux Administration, Reverse Proxy
  and Application Gateway, Application Deployment, Multi-Server Management,
  API and Integration, Database Management, Configuration and Template,
  Reseller and Delegated Administration, Service Plans and Packages,
  License and System Identity, Maintenance and Announcement,
  Version and Release Management.
- Automation Center with one systemd timer per task, and a Service Control Center.
- Administrator Management: named accounts, PBKDF2 passwords, optional TOTP
  two-factor, login history, and a root-only `veltrix admin-reset`.
- Reports and Statistics with CSV and JSON export.
- Read-only management API with hashed bearer tokens and a rate limit.
- `update.sh` for a safe file update with a configuration backup.
- Searchable main menu.
- 24 new tests (74 in total).

### Changed

- The main menu now holds 38 entries.
- The dashboard shows the administrator name after login.

## 1.0.0

First release.

### Added

- Blue terminal dashboard with six panels: server, performance, Docker,
  network, services and protocols, capability.
- 21-entry numbered menu with functional submenus.
- SSH accounts: create, list, detail, renew, change password, enable, disable,
  delete, search, expiry, online users, sessions, disconnect, statistics,
  SSH settings, port change with socket-activation support, login history.
- Mixed-case SSH user names through `useradd --badname`, verified with
  `getent`.
- No password complexity rules. Any non-empty password without a newline.
- One SSH session per account through `pam_limits maxlogins`.
- SSH over WebSocket bridge with a real RFC 6455 handshake, path check and
  client probe.
- HTTP Custom payload built from the real host and path.
- VLESS (WebSocket and gRPC), VMess, Trojan and Shadowsocks accounts with
  links and client configs.
- Xray discovery, config generation, validation, atomic apply and rollback.
- Per-account Xray traffic through the stats API.
- Domain and subdomain management with DNS checks, Nginx, Apache, Caddy and
  Certbot.
- Firewall and SSH security management that keeps the current session safe.
- Backup and restore with SHA-256 checks, plus systemd timers for expiry,
  health, traffic sampling and backup.
- Server message: sshd banner and login script.
- Diagnostics: port conflicts, WebSocket handshake, HTTP payload, real
  loopback traffic per protocol, support report.
- Telegram notifications.
- 49 unit and integration tests, and a live test that sends real HTTP traffic
  through every protocol.

### Known limits

- Per-user SSH traffic is not measured.
- Apache cannot proxy gRPC.
- Shadowsocks 2022 methods are single-user in Xray, so `aes-256-gcm` is used.
