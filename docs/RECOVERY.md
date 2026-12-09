# Recovery

## You lost SSH access

1. Open the VPS console from your provider.
2. Log in as root.
3. Check the service:

```bash
systemctl status ssh
ss -lntp | grep -E 'sshd|dropbear'
```

4. If the port was changed and is wrong:

```bash
ls /etc/ssh/sshd_config.d/
rm /etc/ssh/sshd_config.d/90-veltrix-security.conf     # port snippet, if present
ls /etc/systemd/system/ssh.socket.d/
rm -rf /etc/systemd/system/ssh.socket.d/10-veltrix.conf
systemctl daemon-reload
systemctl restart ssh.socket ssh
ss -lntp | grep sshd
```

5. Dropbear is the backup door, usually on port 143:

```bash
systemctl status dropbear
```

## Xray config is broken

The old config is copied to `/etc/deizzen-veltrix/backups/xray/` on every
apply. The apply function also restores the previous file by itself when the
new config or the restart fails.

Manual restore:

```bash
ls -t /etc/deizzen-veltrix/backups/xray/
cp /etc/deizzen-veltrix/backups/xray/config-YYYYmmdd-HHMMSS.json /usr/local/etc/xray/config.json
xray run -test -c /usr/local/etc/xray/config.json
systemctl restart xray
```

Then rebuild from the database:

```bash
sudo veltrix        # Installation & Maintenance → Rebuild Configuration
```

## Nginx is broken

```bash
nginx -t
ls /etc/nginx/sites-available/veltrix-*.conf*
```

Every write leaves a `.bak-<timestamp>` file next to the site. Restore it and
run `nginx -t` before a reload.

## Restore a full backup

Menu: `12. Backup & Recovery → Restore Backup`. The current state is saved
first, so a restore can be undone.

Command line:

```bash
sudo veltrix backup list
```

## Full reinstall that keeps accounts

```bash
sudo bash install.sh
```

The account database lives in `/etc/deizzen-veltrix/veltrix.db` and is not
touched by the installer.
