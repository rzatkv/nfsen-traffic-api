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

if [ ! -f "$ENV_FILE" ]; then
  TOKEN="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  cat > "$ENV_FILE" <<EOF
API_TOKEN=$TOKEN
API_BIND=127.0.0.1
API_PORT=8088
NFLOW_DIR=/data/nfsen-ng/live/Cisco7606
INTERFACES_ENV=/etc/nfsen-ng-interfaces.env
ROUTER_NAME=Cisco7606
EOF
  chmod 600 "$ENV_FILE"
  echo "Generated API token (also saved in $ENV_FILE):"
  echo "$TOKEN"
else
  echo "Keeping existing $ENV_FILE"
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
# The API only reads nfcapd files and the interfaces env file.
ProtectSystem=strict
ReadOnlyPaths=/data/nfsen-ng /etc/nfsen-ng-interfaces.env
PrivateTmp=true
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now nfsen-traffic-api
sleep 1
systemctl --no-pager --full status nfsen-traffic-api | head -12
curl -s http://127.0.0.1:8088/health && echo
