#!/usr/bin/env bash
# NetFlow Panel disk guard.
#
# Watches disk usage and prunes ONLY files owned by the NetFlow Panel
# (its logs, its install log, its app/nginx backups). It NEVER deletes
# nfsen-ng data, nfcapd capture files, or anything under NFLOW_DIR:
# raw capture retention belongs to nfsen-ng / nfcapd, not to this panel.
#
# Thresholds (from /etc/netflow-panel.env, with defaults):
#   NETFLOW_DISK_WARN_PERCENT      default 85
#   NETFLOW_DISK_CRITICAL_PERCENT  default 92
# Exit code: 0 = ok or recovered, 1 = still critical after pruning.
set -u

ENV_FILE="/etc/netflow-panel.env"
LOG_DIR="/var/log/netflow-panel"
LOG_FILE="${LOG_DIR}/disk-guard.log"
BACKUP_DIR="/var/backups/netflow-panel"
INSTALL_LOG="/var/log/netflow-panel-install.log"

NFLOW_DIR="/data/nfsen-ng/live/Cisco7606"
WARN_PERCENT=85
CRITICAL_PERCENT=92

# Read single keys from the env file; never source it (it holds secrets).
get_env() {
    [ -r "$ENV_FILE" ] || return 0
    sed -n "s/^$1=//p" "$ENV_FILE" 2>/dev/null | tail -n 1 | sed 's/^"//; s/"$//'
}
v="$(get_env NFLOW_DIR)"; [ -n "$v" ] && NFLOW_DIR="$v"
v="$(get_env NETFLOW_DISK_WARN_PERCENT)"; [ -n "$v" ] && WARN_PERCENT="$v"
v="$(get_env NETFLOW_DISK_CRITICAL_PERCENT)"; [ -n "$v" ] && CRITICAL_PERCENT="$v"

mkdir -p "$LOG_DIR" 2>/dev/null || true

log() {
    local line
    line="$(date '+%Y-%m-%d %H:%M:%S') [disk-guard] $*"
    echo "$line"
    echo "$line" >>"$LOG_FILE" 2>/dev/null || true
    logger -t netflow-disk-guard -- "$*" 2>/dev/null || true
}

# usage_percent <path> -> integer percent used of the containing filesystem
usage_percent() {
    df -P "$1" 2>/dev/null | awk 'NR==2 {gsub(/%/,"",$5); print $5}'
}

prune_panel_files() {
    # Panel logs older than 14 days (logrotate normally handles these).
    if [ -d "$LOG_DIR" ]; then
        find "$LOG_DIR" -maxdepth 1 -type f -name '*.log.*' -mtime +14 -delete 2>/dev/null || true
        find "$LOG_DIR" -maxdepth 1 -type f -name '*.gz' -mtime +14 -delete 2>/dev/null || true
    fi
    # App / nginx backups: keep the newest 5 of each kind, drop the rest
    # when older than 14 days.
    if [ -d "$BACKUP_DIR" ]; then
        local f count=0
        while IFS= read -r f; do
            [ -n "$f" ] || continue
            count=$((count + 1))
            if [ "$count" -gt 5 ]; then
                find "$f" -maxdepth 0 -mtime +14 -exec rm -rf {} + 2>/dev/null || true
            fi
        done <<EOF
$(ls -1dt "$BACKUP_DIR"/app-* "$BACKUP_DIR"/nginx-* 2>/dev/null)
EOF
    fi
    # Oversized install log: rotate it aside (never truncate silently).
    if [ -f "$INSTALL_LOG" ]; then
        local size
        size="$(stat -c %s "$INSTALL_LOG" 2>/dev/null || echo 0)"
        if [ "$size" -gt 52428800 ]; then
            mv "$INSTALL_LOG" "${INSTALL_LOG}.$(date '+%Y%m%d%H%M%S')" 2>/dev/null || true
            log "rotated oversized install log (${size} bytes)"
        fi
    fi
}

check_path() {
    local path="$1" label="$2" pct
    [ -e "$path" ] || return 0
    pct="$(usage_percent "$path")"
    [ -n "$pct" ] || return 0
    if [ "$pct" -ge "$CRITICAL_PERCENT" ]; then
        log "CRITICAL: ${label} (${path}) at ${pct}% (threshold ${CRITICAL_PERCENT}%)"
        return 2
    elif [ "$pct" -ge "$WARN_PERCENT" ]; then
        log "WARNING: ${label} (${path}) at ${pct}% (threshold ${WARN_PERCENT}%)"
        return 1
    fi
    log "ok: ${label} (${path}) at ${pct}%"
    return 0
}

worst=0
check_path "/" "root filesystem" || worst=$?
if [ -d "$NFLOW_DIR" ]; then
    rc=0
    check_path "$NFLOW_DIR" "nfcapd data filesystem" || rc=$?
    [ "$rc" -gt "$worst" ] && worst="$rc"
    # Report capture size for the operator; never delete any of it.
    du_line="$(du -sh "$NFLOW_DIR" 2>/dev/null | awk '{print $1}')"
    [ -n "$du_line" ] && log "nfcapd data size ${du_line} at ${NFLOW_DIR} (retention owned by nfsen-ng, untouched)"
fi

if [ "$worst" -ge 1 ]; then
    log "pruning panel-owned files only (logs/backups); nfcapd data is never touched"
    prune_panel_files
fi

if [ "$worst" -ge 2 ]; then
    # Last resort, still panel/system-log scope only: cap the journal.
    journalctl --vacuum-size=200M >/dev/null 2>&1 || true
    pct_after="$(usage_percent /)"
    if [ -n "$pct_after" ] && [ "$pct_after" -ge "$CRITICAL_PERCENT" ]; then
        log "still critical after pruning (${pct_after}%); operator action required - check nfcapd retention in nfsen-ng"
        exit 1
    fi
    log "recovered below critical threshold (${pct_after:-?}%)"
fi

exit 0
