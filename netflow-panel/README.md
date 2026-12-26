# NetFlow Panel

A lightweight NetFlow traffic panel for an existing **nfsen-ng / nfcapd**
collection. Every 3 minutes the collector aggregates the newest nfcapd
capture files per interface (exact integer bytes/packets/flows, no
rounding) into MySQL; the web service serves the dashboard and JSON API
on `127.0.0.1:8090` behind an nginx reverse proxy
(`netflow.icdp.ir` by default).

The panel is a **reader** of the capture directory. It never deletes,
moves, or modifies nfsen-ng data or nfcapd files, and installing it
does not interrupt collection.

## Requirements

- Ubuntu or Debian with systemd, root access
- An existing nfcapd collection (nfsen-ng) writing capture files,
  by default under `/data/nfsen-ng/live/Cisco7606`
- DNS for the public hostname pointing at the server (for nginx)

Installed automatically when missing (and skipped when already
present): `python3` (>= 3.9), MySQL server (`mysql-server`, falling
back to `default-mysql-server` on Debian), `nginx`, `nfdump`
(provides `nfdump` + `nfcapd`), `python3-pymysql`, `curl`.
No pip packages and no other runtime dependencies.

## Install

```bash
git clone <this-repo> netflow-panel
cd netflow-panel
sudo ./install.sh
```

On a terminal the installer prompts for the admin username and
password (empty password = generate a strong one). Non-interactive:

```bash
sudo ./install.sh --admin-user admin --admin-password 'change-me-now'
```

Options:

| Option | Default | Meaning |
|---|---|---|
| `--repair` | – | Repair an existing installation (idempotent) |
| `--update` | – | Update app code + units and restart (idempotent) |
| `--admin-user NAME` | existing, else `admin` | Admin username |
| `--admin-password PASS` | prompt, else generated | Admin password; resets the admin account when given |
| `--domain DOMAIN` | `netflow.icdp.ir` | Public hostname for the nginx vhost |
| `--port PORT` | `8090` | Local app port behind nginx |
| `--nflow-dir PATH` | existing env, else `/data/nfsen-ng/live/Cisco7606` | nfcapd capture directory |

Admin passwords must be at least 8 characters and must not contain
whitespace or any of `" ' \ $ \` #` (env-file safety).

What the installer does:

1. Checks python3 / MySQL / nginx / nfdump / PyMySQL / curl and
   installs **only the missing** packages. Terminal output is
   English step lines only; all package-manager output goes to
   `/var/log/netflow-panel-install.log`.
2. Creates the `netflow` system user and directories
   (`/opt/netflow-panel`, `/var/lib/netflow-panel`,
   `/var/log/netflow-panel`, `/var/backups/netflow-panel`).
   The previous app copy is backed up under
   `/var/backups/netflow-panel/app-<timestamp>/` before updating.
3. Creates the MySQL database `netflow_panel` and user
   `netflow_panel` (`127.0.0.1` + `localhost`) with a generated
   password. The password is stored only in
   `/etc/netflow-panel.env` (root:root, mode 600) and is **never
   printed** or logged. On repair/update the existing password is
   reused, never rotated silently.
4. Writes `/etc/netflow-panel.env` (mode 600) and, when the admin
   password is explicit or newly generated, initialises the schema
   (via the app's own `app.db`) and upserts the admin account.
   A generated admin password is written to
   `/root/netflow-panel-credentials.txt` (mode 600), never printed.
   A plain `--repair`/`--update` never resets the admin password.
5. Installs the systemd units and scripts from `deploy/`
   (embedded copies in `install.sh` are the fallback when `deploy/`
   is absent; keep the two in sync when editing).
6. Writes the nginx vhost `netflow.icdp.ir` reverse-proxying to
   `127.0.0.1:8090`. An existing vhost is first backed up to
   `/var/backups/netflow-panel/nginx-<domain>-<timestamp>.conf`;
   an existing TLS certificate is carried into the new vhost.
   If `nginx -t` fails, the previous vhost is restored
   automatically. Manual rollback:
   `cp <backup> /etc/nginx/sites-available/netflow.icdp.ir && nginx -t && systemctl reload nginx`
7. Enables and starts the services, runs the collector once, and
   verifies `GET http://127.0.0.1:8090/api/health`.

Re-running the installer, `--repair`, and `--update` are all
idempotent and preserve secrets, the database, and capture data.

### HTTPS

If the previous vhost already had a certificate, it is preserved.
Otherwise the vhost is HTTP-only; add TLS with your usual tooling,
for example `certbot --nginx -d netflow.icdp.ir`. Later installer
runs will then preserve that certificate.

## Services

| Unit | Schedule | Purpose |
|---|---|---|
| `netflow-panel.service` | always on | Web UI + API: `python3 -m app.server` as user `netflow`, bound to `127.0.0.1:$NETFLOW_PORT` |
| `netflow-collector.timer` → `netflow-collector.service` | every 3 min | `python3 -m app.collector`: aggregate new nfcapd files into MySQL (idempotent per file) |
| `netflow-disk-guard.timer` → `netflow-disk-guard.service` | every 15 min | Disk-usage guard; prunes **panel-owned** logs/backups only |
| `netflow-nfcapd-watchdog.timer` → `netflow-nfcapd-watchdog.service` | every 5 min | Restarts the existing nfsen-ng/nfcapd service if collection is down; warns on stale captures |

Useful commands:

```bash
systemctl status netflow-panel netflow-collector.timer
journalctl -u netflow-panel -f
journalctl -u netflow-collector -n 50
systemctl list-timers 'netflow-*'
curl -s http://127.0.0.1:8090/api/health
```

## Configuration

All configuration lives in `/etc/netflow-panel.env` (mode 600,
read by systemd as root before dropping to the `netflow` user).
Edit it and restart `netflow-panel` (and let the collector timer
pick it up) to apply changes. Unknown keys are preserved across
installer runs.

| Variable | Default | Used by |
|---|---|---|
| `NETFLOW_PORT` | `8090` | web service bind port (127.0.0.1 only) |
| `NETFLOW_DOMAIN` | `netflow.icdp.ir` | installer / nginx vhost name |
| `NETFLOW_ADMIN_USER` / `NETFLOW_ADMIN_PASSWORD` | set at install | admin seed/upsert; the app also seeds this admin on first start if the users table is empty |
| `MYSQL_HOST` / `MYSQL_DB` / `MYSQL_USER` / `MYSQL_PASSWORD` | `127.0.0.1` / `netflow_panel` / `netflow_panel` / generated | app + collector |
| `NFLOW_DIR` | `/data/nfsen-ng/live/Cisco7606` | collector + watchdog capture directory (read-only) |
| `NFDUMP_BIN` | `nfdump` | collector |
| `NETFLOW_DISK_WARN_PERCENT` / `NETFLOW_DISK_CRITICAL_PERCENT` | `85` / `92` | disk guard thresholds |
| `NETFLOW_NFCAPD_STALE_MINUTES` | `20` | watchdog stale-capture warning |

## Usage

Open `http://netflow.icdp.ir/` (or `https://…` once TLS is set up)
and log in with the admin account. From the panel an admin manages
users, dashboards, and API keys. Interface names/descriptions are
read from the `netflow_meta.interfaces` table when reachable,
falling back to the interface indexes seen in the traffic data.

## API

Base URL: `http://netflow.icdp.ir` (JSON everywhere).
Session auth: `POST /api/auth/login` with
`{"username": "…", "password": "…"}` sets the `nf_session` cookie
(7 days); `POST /api/auth/logout` clears it.
API-key auth (admin-created keys, shown once at creation):
`Authorization: Bearer nf_…` or `X-API-Token: nf_…`.

| Endpoint | Auth | Description |
|---|---|---|
| `GET /api/health` (alias `/health`) | none | Service/DB health |
| `POST /api/auth/login`, `POST /api/auth/logout` | – / session | Session login/logout |
| `GET /api/me` | session | Current user |
| `GET /api/interfaces` | session | Interfaces with names |
| `GET /api/series?from=<epoch>&to=<epoch>&step=<sec>&interface=<ifindex>` | session | 3-minute bucket series (defaults: last 24 h, step 180) |
| `GET /api/daily?from=YYYY-MM-DD&to=YYYY-MM-DD` | session | Daily totals per interface |
| `GET /api/alerts` | session | Latest 50 alerts |
| `GET/POST /api/dashboards`, `PUT/DELETE /api/dashboards/<id>` | session | Per-user dashboards |
| `GET/POST /api/users`, `PUT/DELETE /api/users/<id>` | admin | User management |
| `GET/POST /api/keys`, `PUT/DELETE /api/keys/<id>` | admin | API-key management |
| `GET /api/v1/interfaces` | API key or session | FlowDS-compatible interface list |
| `GET /api/v1/traffic?from=YYYY-MM-DD&to=YYYY-MM-DD` (alias `/api/v1/traffic/batch`) | API key or session | FlowDS-compatible per-interface totals: `upload_bytes`, `download_bytes`, `total_bytes`, `flows` (exact integers) |

Example:

```bash
curl -s -H 'Authorization: Bearer nf_…' \
  'http://netflow.icdp.ir/api/v1/traffic?from=2026-12-01&to=2026-12-26'
```

## Retention

- **Raw nfcapd captures**: owned by nfsen-ng/nfcapd. The panel,
  installer, disk guard, and watchdog never delete or modify them;
  set capture retention in nfsen-ng.
- **3-minute buckets** (`buckets` table): kept **14 days**, pruned
  by the collector on every run.
- **Hourly rollups**: kept **90 days**.
- **Daily totals** (`daily` table): kept **forever** (one small row
  per interface per day).
- **Panel logs** (`/var/log/netflow-panel/`): logrotate weekly,
  8 rotations; the disk guard additionally prunes panel logs and
  app/nginx backups older than 14 days (keeping the newest 5
  backups) when disk usage passes the warning threshold, and caps
  the systemd journal at 200 MB at the critical threshold.
- **Backups** (`/var/backups/netflow-panel/`, mode 700): previous
  app copies and nginx vhosts from installer runs.

## Troubleshooting

- Panel not answering: `systemctl status netflow-panel`,
  `journalctl -u netflow-panel -n 50`, check
  `/var/log/netflow-panel-install.log` for the install transcript.
- No traffic data: `journalctl -u netflow-collector -n 50`; verify
  `NFLOW_DIR` in `/etc/netflow-panel.env` matches the nfsen-ng
  profile directory and that fresh `nfcapd.*` files appear there
  (the watchdog logs staleness to
  `/var/log/netflow-panel/nfcapd-watchdog.log`).
- Disk pressure: see `/var/log/netflow-panel/disk-guard.log`. If
  captures are the cause, shorten retention in nfsen-ng — the
  guard deliberately never touches capture files.
- Reset the admin password:
  `sudo ./install.sh --repair --admin-password 'new-password'`
