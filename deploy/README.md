# AntiArtex — Docker deployment (nginx + nginx-ui + monitor)

A self-contained stack that shows AntiArtex protecting a real nginx, with the
[nginx-ui](https://github.com/0xJacky/nginx-ui) web dashboard for browsing the
server's config and logs.

Three services share one access-log volume:

| Service | Image | Role |
|---------|-------|------|
| `nginx` | `nginx:1.27-alpine` | The protected web server. Serves a demo site and writes a **combined**-format access log to the shared `nginx-logs` volume. |
| `nginx-ui` | `uozi/nginx-ui:latest` | The web dashboard: browse config, **view the access/error logs**, manage certs. Reads the same `nginx-logs` volume, so it shows the protected server's traffic. |
| `antiartex` | built from `../Dockerfile` | The live monitor. Tails the shared access log and prints a verdict whenever a client looks like a scanner/agent. **Alert mode** — observe only, never blocks. |

## Quick start

```bash
cd deploy
docker compose up -d --build
```

Then:

- **Demo site** → http://localhost:8081/ (try http://localhost:8081/.env — it 404s)
- **nginx-ui dashboard** → http://localhost:8080/ (first visit opens `/install` to create the admin account)
- **AntiArtex verdicts** → `docker compose logs -f antiartex`

### See it catch a scanner

Generate some scanner-shaped traffic against the demo site, then watch the monitor:

```bash
for p in .env .git/config wp-login.php admin phpmyadmin config.php \
         backup.sql xmlrpc.php .aws/credentials wp-config.php.bak; do
  curl -s -o /dev/null "http://localhost:8081/$p"
done
docker compose logs antiartex
```

You'll see a line like:

```json
{"ts": 1798734387.4, "client_ip": "172.31.0.1", "verdict": "yes", "reason": "probe", "requests_seen": 21, "core_score": 0.999991}
```

(`client_ip` is the Docker gateway here, since all the curls share one source IP.
Behind a real proxy, use nginx `realip` so the true client IP is logged — see the
main README.)

## Ports

| Host port | Container | What |
|-----------|-----------|------|
| `8081` | `nginx:80` | the protected demo site |
| `8080` | `nginx-ui:9000` | the nginx-ui web panel |

If a port is already taken, change the left-hand side in `docker-compose.yml`
(or add a `docker-compose.override.yml`). The nginx-ui panel is on **container
port 9000** (not 80).

## Blocking instead of just alerting

The monitor runs in `alert` mode by default — it reports, it does not block.
Log-based IP blocking has an inherent false-positive risk (a page that
force-loads a probe URL can get an ordinary visitor banned; see the main
README's "Blocking and its risks"). To enable blocking:

1. Give the `antiartex` service a **writable** mount for a deny file, e.g. a
   `deny:/deny` volume also mounted into `nginx`, and change its command to:
   ```yaml
   command: ["monitor", "/var/log/nginx/access.log",
             "--mode", "block-confirmed", "--block-file", "/deny/antiartex-deny.conf"]
   ```
2. `include /deny/antiartex-deny.conf;` inside the nginx `http {}` block
   (`deploy/nginx/demo.conf` is a `server` block — add the include at the http
   level via your own `nginx.conf`).
3. Reload nginx after the deny file changes (the monitor never reloads nginx
   itself). `block-confirmed` only blocks high-precision standalone rule hits.

## Notes & security

- **MFA:** `NGINX_UI_AUTH_MFA_REQUIRED=false` is set for a frictionless local
  first run. Remove it (or set `true`) for anything internet-facing.
- **Docker socket:** the upstream nginx-ui example mounts
  `/var/run/docker.sock` for in-UI upgrades. It is deliberately **omitted** here
  — mounting it gives the container root on the host. Upgrade by pulling a newer
  image instead.
- **nginx-ui owns its own `/etc/nginx`** (the `nginx-ui-conf` volume); the
  protected `nginx` service has its own config (`nginx/demo.conf`). They share
  only the log volume. Editing the demo site's config from the UI is therefore
  not wired up — the UI's role in this stack is log viewing and monitoring.
- **Teardown:** `docker compose down` (add `-v` to also drop the volumes).
