#!/usr/bin/env bash
# NetFlow Panel nfcapd watchdog.
#
# Verifies that nfcapd collection is alive. If no nfcapd process is
# running, it restarts the existing collection service (nfsen-ng /
# nfcapd / nfdump unit, whichever exists). It never starts nfcapd with
# guessed arguments and never deletes or moves capture files: the
# collection configuration belongs to nfsen-ng.
#
# Also warns when the newest capture file under NFLOW_DIR is stale
# (older than NETFLOW_NFCAPD_STALE_MINUTES, default 20), which usually
# means the exporter stopped sending flows.
# Exit code: 0 = collection running, 1 = down and could not restart.
set -u

ENV_FILE="/etc/netflow-panel.env"
LOG_DIR="/var/log/netflow-panel"
LOG_FILE="${LOG_DIR}/nfcapd-watchdog.log"

NFLOW_DIR="/data/nfsen-ng/live/Cisco7606"
STALE_MINUTES=20

# Read single keys from the env file; never source it (it holds secrets).
get_env() {
    [ -r "$ENV_FILE" ] || return 0
    sed -n "s/^$1=//p" "$ENV_FILE" 2>/dev/null | tail -n 1 | sed 's/^"//; s/"$//'
}
v="$(get_env NFLOW_DIR)"; [ -n "$v" ] && NFLOW_DIR="$v"
v="$(get_env NETFLOW_NFCAPD_STALE_MINUTES)"; [ -n "$v" ] && STALE_MINUTES="$v"

mkdir -p "$LOG_DIR" 2>/dev/null || true

log() {
    local line
    line="$(date '+%Y-%m-%d %H:%M:%S') [nfcapd-watchdog] $*"
    echo "$line"
    echo "$line" >>"$LOG_FILE" 2>/dev/null || true
    logger -t netflow-nfcapd-watchdog -- "$*" 2>/dev/null || true
}

nfcapd_running() {
    pgrep -x nfcapd >/dev/null 2>&1
}

check_freshness() {
    [ -d "$NFLOW_DIR" ] || { log "WARNING: NFLOW_DIR ${NFLOW_DIR} does not exist"; return 0; }
    local newest
    newest="$(find "$NFLOW_DIR" -maxdepth 3 -type f -name 'nfcapd.*' -mmin "-${STALE_MINUTES}" -print -quit 2>/dev/null)"
    if [ -z "$newest" ]; then
        log "WARNING: no nfcapd file newer than ${STALE_MINUTES} minutes under ${NFLOW_DIR} (exporter silent or collection stalled)"
    else
        log "ok: fresh capture file present (${newest})"
    fi
}

if nfcapd_running; then
    log "ok: nfcapd is running (pid $(pgrep -x nfcapd | tr '\n' ' '))"
    check_freshness
    exit 0
fi

log "ERROR: nfcapd is not running; attempting to restart the collection service"
restarted=0
for unit in nfsen-ng.service nfcapd.service nfdump.service; do
    if systemctl list-unit-files "$unit" --no-legend 2>/dev/null | grep -q "^${unit}"; then
        log "restarting ${unit}"
        if systemctl restart "$unit" >>"$LOG_FILE" 2>&1; then
            restarted=1
        else
            log "ERROR: systemctl restart ${unit} failed"
        fi
        break
    fi
done

if [ "$restarted" -eq 0 ]; then
    log "ERROR: no nfsen-ng/nfcapd/nfdump systemd unit found; not starting nfcapd with guessed arguments - operator action required"
    exit 1
fi

sleep 3
if nfcapd_running; then
    log "ok: nfcapd recovered after restart (pid $(pgrep -x nfcapd | tr '\n' ' '))"
    check_freshness
    exit 0
fi

log "ERROR: nfcapd still not running after service restart; operator action required"
exit 1
