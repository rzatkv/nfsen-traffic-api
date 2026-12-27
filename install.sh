#!/bin/bash
# Install the NfSen Traffic API as a systemd service.
# Run as root on the nfsen-ng server, from the repository directory.
set -euo pipefail

APP_DIR=/opt/nfsen-traffic-api
ENV_FILE=/etc/nfsen-traffic-api.env
SERVICE=/etc/systemd/system/nfsen-traffic-api.service
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"

command -v python3 >/dev/null || { echo "python3 not found"; exit 1; }
command -v nfdump  >/dev/null || { echo "nfdump not found (apt install nfdump)"; exit 1; }

mkdir -p "$APP_DIR"
install -m 755 "$SRC_DIR/app.py" "$APP_DIR/app.py"

gen_secret() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

if [ ! -f "$ENV_FILE" ]; then
  TOKEN="$(gen_secret)"
  DB_PASS="$(gen_secret)"
  cat > "$ENV_FILE" <<EOF
API_TOKEN=$TOKEN
API_BIND=127.0.0.1
API_PORT=8088
NFLOW_DIR=/data/nfsen-ng/live/Cisco7606
INTERFACES_ENV=/etc/nfsen-ng-interfaces.env
ROUTER_NAME=Cisco7606
MYSQL_HOST=localhost
MYSQL_USER=nfsen_api
MYSQL_PASSWORD=$DB_PASS
MYSQL_DB=netflow_meta
NFCAPD_PID=/data/nfsen-ng/nfcapd.pid
EOF
  chmod 600 "$ENV_FILE"
  echo "Generated API token and saved it in $ENV_FILE (not printed)."
else
  echo "Keeping existing $ENV_FILE"
  DB_PASS="$(grep -E '^MYSQL_PASSWORD=' "$ENV_FILE" | cut -d= -f2- || true)"
  grep -qE '^NFCAPD_PID=' "$ENV_FILE" || \
    echo "NFCAPD_PID=/data/nfsen-ng/nfcapd.pid" >> "$ENV_FILE"
fi

# MySQL user for interface lookups and interface create/update.
# Tries root via the local
# socket first (Ubuntu default auth_socket when run with sudo); if that
# fails, prints manual instructions that read the password from the env
# file on the server. The password itself is never printed.
if [ -n "${DB_PASS:-}" ] && command -v mysql >/dev/null; then
  SQL="CREATE USER IF NOT EXISTS 'nfsen_api'@'localhost' IDENTIFIED BY '$DB_PASS';
ALTER USER 'nfsen_api'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT SELECT, INSERT, UPDATE, DELETE ON netflow_meta.interfaces TO 'nfsen_api'@'localhost';
FLUSH PRIVILEGES;"
  if mysql -u root -e "$SQL" 2>/dev/null; then
    echo "MySQL user nfsen_api ready (SELECT, INSERT, UPDATE, DELETE on netflow_meta.interfaces)."
  else
    # Never print $SQL: it embeds the live database password. The manual
    # fallback reads the password from the env file on the server itself.
    echo "Could not create the MySQL user automatically."
    echo "Run this once with your MySQL root password (the database password is read from $ENV_FILE and never printed):"
    cat <<'MANUAL'
  DBPASS="$(grep -E '^MYSQL_PASSWORD=' /etc/nfsen-traffic-api.env | cut -d= -f2-)"
  mysql -u root -p -e "CREATE USER IF NOT EXISTS 'nfsen_api'@'localhost' IDENTIFIED BY '$DBPASS'; ALTER USER 'nfsen_api'@'localhost' IDENTIFIED BY '$DBPASS'; GRANT SELECT, INSERT, UPDATE, DELETE ON netflow_meta.interfaces TO 'nfsen_api'@'localhost'; FLUSH PRIVILEGES;"
MANUAL
  fi
fi

cat > "$SERVICE" <<'EOF'
[Unit]
Description=NfSen Traffic API
After=network.target nfsen-ng.service

[Service]
Type=simple
EnvironmentFile=/etc/nfsen-traffic-api.env
ExecStart=/usr/bin/python3 /opt/nfsen-traffic-api/app.py
Restart=on-failure
RestartSec=3
# Reads nfcapd files; writes only its bucket cache under /var/lib.
ProtectSystem=strict
ReadOnlyPaths=/data/nfsen-ng /etc/nfsen-ng-interfaces.env
StateDirectory=nfsen-traffic-api
ReadWritePaths=/var/lib/nfsen-traffic-api
PrivateTmp=true
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

# nfsen-ng reads NFSEN_INTERFACES only at service start. After an
# interface create/update/delete the API touches the trigger file and
# this path unit regenerates the env file and restarts nfsen-ng, so
# the panel picks the change up without a manual restart.
mkdir -p /var/lib/nfsen-traffic-api
touch /var/lib/nfsen-traffic-api/reload-interfaces
# Last successful token auth (epoch seconds), written fail-open by the
# API so the NetFlow Panel can show a truthful Last used for this token
# (FlowDS authenticates here, not against the panel). World-readable so
# the panel user (netflow) can read it; contains no secret. Existing
# value is preserved on reinstall/update.
chmod 755 /var/lib/nfsen-traffic-api
[ -f /var/lib/nfsen-traffic-api/token-last-used ] || \
  install -m 644 /dev/null /var/lib/nfsen-traffic-api/token-last-used
chmod 644 /var/lib/nfsen-traffic-api/token-last-used
cat > /etc/systemd/system/nfsen-interfaces-sync.service <<'EOF'
[Unit]
Description=Sync nfsen-ng interfaces after API change
After=network.target

[Service]
Type=oneshot
ExecStart=/bin/bash -c 'sleep 2; if [ -x /usr/local/bin/update-nfsen-interfaces.sh ]; then /usr/local/bin/update-nfsen-interfaces.sh; fi; systemctl restart nfsen-ng.service'
EOF
cat > /etc/systemd/system/nfsen-interfaces-sync.path <<'EOF'
[Unit]
Description=Watch for NfSen interface changes from the API

[Path]
PathModified=/var/lib/nfsen-traffic-api/reload-interfaces
Unit=nfsen-interfaces-sync.service

[Install]
WantedBy=multi-user.target
EOF

# ---------------------------------------------------------------------
# Gap prevention (2026-12-23 outage: disk filled, nfcapd stuck, three
# days of flows lost silently). Two cron jobs:
#   nfsen-disk-guard.sh      every 10 min: drop nfcapd files older
#                            than 3 days; while the disk is over 80%
#                            full, delete the oldest day folders
#                            (never today's) until it is back under.
#   nfsen-nfcapd-watchdog.sh every 5 min: if nfcapd is dead or no
#                            finished file appeared for 10 minutes,
#                            kill the stuck process, clear
#                            nfcapd.current.*, restart nfcapd with
#                            the exact live arguments. At most one
#                            restart per 10 minutes (stamp file), so
#                            a persistent fault cannot restart-loop.
# Deliberately NO systemd unit for nfcapd itself: on this server
# nfcapd is started manually / by nfsen-ng, and a second supervisor
# would fight it (double bind on UDP 9996, pidfile races). The
# watchdog cron only acts when collection is already broken.
# ---------------------------------------------------------------------
cat > /usr/local/bin/nfsen-disk-guard.sh <<'GUARD'
#!/bin/bash
# Keep the nfcapd disk from filling up (see install.sh header).
set -u
NFLOW_DIR="${NFLOW_DIR:-/data/nfsen-ng/live/Cisco7606}"
RETENTION_MINUTES="${RETENTION_MINUTES:-4320}"   # 3 days
DISK_LIMIT="${DISK_LIMIT:-80}"                   # percent
log() { echo "$(date '+%F %T') disk-guard: $*"; }

[ -d "$NFLOW_DIR" ] || { log "$NFLOW_DIR missing, nothing to do"; exit 0; }
exec 9>/var/lock/nfsen-disk-guard.lock
flock -n 9 || exit 0

# 1) Retention: finished buckets older than 3 days go, always.
find "$NFLOW_DIR" -type f -name 'nfcapd.*' \
  ! -name 'nfcapd.current.*' -mmin "+$RETENTION_MINUTES" -delete
find "$NFLOW_DIR" -mindepth 1 -type d -empty -delete 2>/dev/null

disk_used_percent() {
  df -P "$NFLOW_DIR" | awk 'NR==2 { gsub(/%/, "", $5); print $5 }'
}

# 2) Emergency: while over the limit, delete the oldest day folder.
#    Today's folder is never touched; if only today remains, stop.
TODAY="$(date '+%Y/%m/%d')"
guard=0
while [ "$(disk_used_percent)" -gt "$DISK_LIMIT" ]; do
  guard=$((guard + 1)); [ "$guard" -le 10000 ] || break
  oldest="$(find "$NFLOW_DIR" -mindepth 3 -maxdepth 3 -type d \
    -regextype posix-extended \
    -regex '.*/[0-9]{4}/[0-9]{2}/[0-9]{2}' 2>/dev/null | sort | head -n 1)"
  if [ -n "$oldest" ] && [ "$oldest" != "$NFLOW_DIR/$TODAY" ]; then
    log "disk $(disk_used_percent)% > ${DISK_LIMIT}%, deleting oldest day $oldest"
    rm -rf -- "$oldest"
    continue
  fi
  # Flat storage fallback: delete the single oldest finished bucket
  # that is not from today.
  oldest_file="$(find "$NFLOW_DIR" -maxdepth 1 -type f \
    -name 'nfcapd.[0-9]*' ! -name "nfcapd.$(date '+%Y%m%d')*" \
    -printf '%T@ %p\n' 2>/dev/null | sort -n | head -n 1 | cut -d' ' -f2-)"
  if [ -n "$oldest_file" ]; then
    log "disk $(disk_used_percent)% > ${DISK_LIMIT}%, deleting oldest file $oldest_file"
    rm -f -- "$oldest_file"
    continue
  fi
  log "disk $(disk_used_percent)% > ${DISK_LIMIT}% but only today's data remains; manual cleanup needed"
  break
done
log "done, disk at $(disk_used_percent)%"
GUARD
chmod 755 /usr/local/bin/nfsen-disk-guard.sh

cat > /usr/local/bin/nfsen-nfcapd-watchdog.sh <<'WATCHDOG'
#!/bin/bash
# Restart nfcapd when collection stalls (see install.sh header).
set -u
NFLOW_DIR="${NFLOW_DIR:-/data/nfsen-ng/live/Cisco7606}"
PIDFILE="${NFCAPD_PID:-/data/nfsen-ng/nfcapd.pid}"
LOG_FILE="${WATCHDOG_LOG:-/var/log/nfsen-watchdog.log}"
STAMP_FILE="${WATCHDOG_STAMP:-/var/run/nfsen-watchdog-last-restart}"
MAX_AGE_SECONDS=600        # no finished bucket for 10 min = gap
MIN_RESTART_INTERVAL=600   # at most one restart per 10 min
log() { echo "$(date '+%F %T') watchdog: $*" >> "$LOG_FILE"; }

exec 9>/var/lock/nfsen-nfcapd-watchdog.lock
flock -n 9 || exit 0

nfcapd_pids() {
  if [ -f "$PIDFILE" ]; then
    pid="$(awk '{print $1}' "$PIDFILE" 2>/dev/null)"
    if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null \
       && [ "$(cat "/proc/$pid/comm" 2>/dev/null)" = "nfcapd" ]; then
      echo "$pid"
    fi
  fi
  pgrep -x nfcapd 2>/dev/null
}

# Age of the newest finished bucket. Only root + today + yesterday
# are scanned, so this stays cheap with hundreds of GB on disk; if
# nothing finished there, collection is stalled by definition.
newest_age() {
  now="$(date +%s)"; newest=0
  for dir in "$NFLOW_DIR" \
             "$NFLOW_DIR/$(date '+%Y/%m/%d')" \
             "$NFLOW_DIR/$(date -d yesterday '+%Y/%m/%d' 2>/dev/null)"; do
    [ -d "$dir" ] || continue
    mtime="$(find "$dir" -maxdepth 1 -type f -name 'nfcapd.[0-9]*' \
      -printf '%T@\n' 2>/dev/null | sort -nr | head -n 1)"
    mtime="${mtime%%.*}"
    if [ -n "${mtime:-}" ] && [ "$mtime" -gt "$newest" ]; then
      newest="$mtime"
    fi
  done
  if [ "$newest" -eq 0 ]; then echo 999999; else echo $((now - newest)); fi
}

pids="$(nfcapd_pids | sort -u)"
age="$(newest_age)"
if [ -n "$pids" ] && [ "$age" -le "$MAX_AGE_SECONDS" ]; then
  exit 0   # healthy: process alive and buckets landing
fi

# Restart-loop guard: one restart per MIN_RESTART_INTERVAL at most.
if [ -f "$STAMP_FILE" ]; then
  last="$(stat -c %Y "$STAMP_FILE" 2>/dev/null || echo 0)"
  if [ $(( $(date +%s) - last )) -lt "$MIN_RESTART_INTERVAL" ]; then
    log "collection stalled (pids='${pids:-none}' newest_age=${age}s) but last restart was <${MIN_RESTART_INTERVAL}s ago; waiting"
    exit 0
  fi
fi
touch "$STAMP_FILE"
log "collection stalled (pids='${pids:-none}' newest_age=${age}s); restarting nfcapd"

for pid in $pids; do kill "$pid" 2>/dev/null; done
sleep 2
for pid in $pids; do
  kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null
done

# A stuck nfcapd leaves a half-written current bucket behind; the
# fresh process must not trip over it.
for dir in "$NFLOW_DIR" \
           "$NFLOW_DIR/$(date '+%Y/%m/%d')" \
           "$NFLOW_DIR/$(date -d yesterday '+%Y/%m/%d' 2>/dev/null)"; do
  [ -d "$dir" ] && rm -f -- "$dir"/nfcapd.current.*
done
rm -f -- "$PIDFILE"
mkdir -p "$NFLOW_DIR"

NFCAPD_BIN="$(command -v nfcapd || echo /usr/bin/nfcapd)"
# Exact arguments of the live collector on this server.
"$NFCAPD_BIN" -D -p 9996 -t 180 -u www-data -g www-data \
  -B 200000 -S 1 -P "$PIDFILE" -w "$NFLOW_DIR" >> "$LOG_FILE" 2>&1
sleep 2
if [ -n "$(nfcapd_pids | sort -u)" ]; then
  log "nfcapd restarted, pid $(nfcapd_pids | sort -u | tr '\n' ' ')"
else
  log "ERROR: nfcapd did not come up after restart; check disk and $LOG_FILE"
fi
WATCHDOG
chmod 755 /usr/local/bin/nfsen-nfcapd-watchdog.sh
touch /var/log/nfsen-watchdog.log /var/log/nfsen-disk-guard.log

# Root crontab, idempotent: drop our old lines, add current ones.
{ crontab -l 2>/dev/null | grep -v 'nfsen-disk-guard\.sh' \
    | grep -v 'nfsen-nfcapd-watchdog\.sh'
  echo '*/10 * * * * /usr/local/bin/nfsen-disk-guard.sh >> /var/log/nfsen-disk-guard.log 2>&1'
  echo '*/5 * * * * /usr/local/bin/nfsen-nfcapd-watchdog.sh'
} | crontab -
echo "Installed disk guard (cron */10) and nfcapd watchdog (cron */5)."

systemctl daemon-reload
systemctl enable --now nfsen-interfaces-sync.path
systemctl enable nfsen-traffic-api
systemctl restart nfsen-traffic-api
sleep 1
systemctl --no-pager --full status nfsen-traffic-api | head -12
# Run both guards once now: frees an already-full disk and revives a
# stuck/dead nfcapd immediately instead of at the next cron tick.
# Both are no-ops when collection is healthy.
/usr/local/bin/nfsen-disk-guard.sh >> /var/log/nfsen-disk-guard.log 2>&1 || true
/usr/local/bin/nfsen-nfcapd-watchdog.sh || true
tail -n 3 /var/log/nfsen-disk-guard.log /var/log/nfsen-watchdog.log
curl -s http://127.0.0.1:8088/health && echo
