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
EOF
  chmod 600 "$ENV_FILE"
  echo "Generated API token (also saved in $ENV_FILE):"
  echo "$TOKEN"
else
  echo "Keeping existing $ENV_FILE"
  DB_PASS="$(grep -E '^MYSQL_PASSWORD=' "$ENV_FILE" | cut -d= -f2- || true)"
fi

# MySQL user for interface lookups and interface create/update.
# Tries root via the local
# socket first (Ubuntu default auth_socket when run with sudo); if that
# fails, prints the SQL to run manually with the MySQL root password.
if [ -n "${DB_PASS:-}" ] && command -v mysql >/dev/null; then
  SQL="CREATE USER IF NOT EXISTS 'nfsen_api'@'localhost' IDENTIFIED BY '$DB_PASS';
ALTER USER 'nfsen_api'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT SELECT, INSERT, UPDATE, DELETE ON netflow_meta.interfaces TO 'nfsen_api'@'localhost';
FLUSH PRIVILEGES;"
  if mysql -u root -e "$SQL" 2>/dev/null; then
    echo "MySQL user nfsen_api ready (SELECT, INSERT, UPDATE, DELETE on netflow_meta.interfaces)."
  else
    echo "Could not create the MySQL user automatically."
    echo "Run this once with your MySQL root password:"
    echo "  mysql -u root -p -e \"$SQL\""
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

systemctl daemon-reload
systemctl enable --now nfsen-interfaces-sync.path
systemctl enable nfsen-traffic-api
systemctl restart nfsen-traffic-api
sleep 1
systemctl --no-pager --full status nfsen-traffic-api | head -12
curl -s http://127.0.0.1:8088/health && echo
