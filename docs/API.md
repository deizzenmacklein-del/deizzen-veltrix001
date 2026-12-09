# Management API

The API is read-only. It never changes an account, a port or a service.

## Enable it

Menu: `26. API & Integration Center → Enable Management API`.

Or from a shell:

```bash
sudo /usr/local/bin/veltrix api --host 127.0.0.1 --port 8787
```

The systemd unit is `veltrix-api`. By default it listens on `127.0.0.1` only.
Open it to the internet only behind a TLS proxy.

## Authentication

Every call needs a token:

```bash
curl -H "Authorization: Bearer dv_xxx" http://127.0.0.1:8787/api/v1/status
```

Create a key in the API menu. The token is shown once. Only its SHA-256 hash is
stored.

Rate limit: 60 requests per minute per key. A revoked key gets HTTP 401.

## Endpoints

| Method | Path | Returns |
|---|---|---|
| GET | `/api/v1/health` | `{"ok": true, "time": ...}` |
| GET | `/api/v1/status` | host, OS, kernel, uptime, load, memory, disk, database, version |
| GET | `/api/v1/accounts` | every account row and the per-protocol counts |
| GET | `/api/v1/traffic` | hour, day, month totals and the top users |
| GET | `/api/v1/services` | Xray, web server and SSH state |

Any other path gives 404. `POST` gives 405.

## Example

```bash
TOKEN=dv_xxx
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/v1/accounts | jq .
```

## Security notes

- Tokens are hashed. There is no endpoint that prints a token.
- The unit runs as root, but every endpoint is a read.
- Put Nginx in front with TLS if a mobile app calls it from outside.
- A wrong or missing token gets 401 and writes nothing to the account data.
