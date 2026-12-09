# Test on a real VPS

The build machine cannot test root actions, systemd, real SSH login, port 22,
or certificate issuance. Run the smoke test on your VPS and paste the output
back.

## Run it

```bash
cd ~/DEIZZEN-VELTRIX
sudo bash tests/vps_smoke.sh 2>&1 | tee /tmp/veltrix-smoke.log
```

The script does this:

| Step | What it proves |
|---|---|
| 1 | Root, Ubuntu, systemd, Python |
| 2 | Every source file is present and compiles |
| 3 | The configuration file is valid |
| 4 | `sshd -t` and the real SSH banner on the configured port |
| 5 | A mixed-case account is created: `DeizzenSmoke` with password `Sm0ke test!` |
| 6 | A real SSH login with that password (through `ssh`, not a mock) |
| 7 | The limit file allows one session per account |
| 8 | WebSocket handshake and SSH banner through the bridge |
| 9 | Xray config validation with the real binary |
| 10 | A real HTTP request through VLESS over the loopback client |
| 11 | The account is deleted and the process is clean |

It creates and deletes one SSH account and one VLESS account. It does not
change ports, firewall rules or certificates.

## Read the result

The last lines are a table:

```
PASS  ssh login as DeizzenSmoke
FAIL  websocket bridge banner
```

Send the whole log. A FAIL line is useful, not a problem: it tells us which
part needs work on your server.

## Manual checks the script cannot do

- Certificate issuance: needs a real domain that points to the server.
- A client app (HTTP Custom, HTTP Injector, Dark Tunnel): import the link or
  the payload from the account card and connect from a phone.
- Port 22 change: do it from a second terminal and keep the first one open.
