#!/usr/bin/env bash
# NetFlow Panel installer (Ubuntu / Debian, systemd, nginx, MySQL).
#
#   sudo ./install.sh [--repair | --update]
#                     [--admin-user NAME] [--admin-password PASSWORD]
#                     [--domain netflow.icdp.ir] [--port 8090]
#                     [--nflow-dir /data/nfsen-ng/live/Cisco7606]
#
# Idempotent: safe to re-run. --repair and --update run the same
# converge-to-desired-state path (missing packages are installed,
# present packages are skipped, units/vhost/env are rewritten,
# existing secrets and data are preserved).
#
# Terminal output is English, virtualizer-style step lines only.
# Package-manager and command output goes to the install log:
#   /var/log/netflow-panel-install.log
# Secrets are never printed to the terminal or written to the log.
#
# This installer NEVER deletes or modifies nfsen-ng data or nfcapd
# capture files. Collection keeps running; the panel only reads the
# capture directory through the collector.
set -u
set -o pipefail

# ---------------------------------------------------------------- constants
APP_NAME="NetFlow Panel"
INSTALL_DIR="/opt/netflow-panel"
LIB_DIR="/usr/local/lib/netflow-panel"
DATA_DIR="/var/lib/netflow-panel"
LOG_DIR="/var/log/netflow-panel"
BACKUP_DIR="/var/backups/netflow-panel"
ENV_FILE="/etc/netflow-panel.env"
CREDENTIALS_FILE="/root/netflow-panel-credentials.txt"
INSTALL_LOG="/var/log/netflow-panel-install.log"
SERVICE_USER="netflow"
DB_NAME="netflow_panel"
DB_USER="netflow_panel"
DB_HOST="127.0.0.1"

DOMAIN="netflow.icdp.ir"
PORT="8090"
NFLOW_DIR_ARG=""
ADMIN_USER_ARG=""
ADMIN_PASSWORD_ARG=""
MODE="install"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TIMESTAMP="$(date '+%Y%m%d%H%M%S')"

# ---------------------------------------------------------------- output
if [ -t 1 ]; then
    C_OK=$'\033[32m'; C_WARN=$'\033[33m'; C_FAIL=$'\033[31m'; C_DIM=$'\033[2m'; C_OFF=$'\033[0m'
else
    C_OK=""; C_WARN=""; C_FAIL=""; C_DIM=""; C_OFF=""
fi

step()  { printf '[ .. ] %s\n' "$*"; }
ok()    { printf '[ %sOK%s ] %s\n' "$C_OK" "$C_OFF" "$*"; }
warn()  { printf '[ %s!!%s ] %s\n' "$C_WARN" "$C_OFF" "$*"; }
info()  { printf '       %s%s%s\n' "$C_DIM" "$*" "$C_OFF"; }
fail()  { printf '[%sFAIL%s] %s\n' "$C_FAIL" "$C_OFF" "$*" >&2; }

log_line() {
    # Installer bookkeeping only - never pass secrets to this function.
    printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >>"$INSTALL_LOG" 2>/dev/null || true
}

die() {
    fail "$*"
    fail "Details: ${INSTALL_LOG}"
    log_line "FAILED: $*"
    exit 1
}

usage() {
    cat <<'EOF'
NetFlow Panel installer (Ubuntu/Debian, must run as root)

Usage:
  sudo ./install.sh [options]

Options:
  --repair                 Repair an existing installation (idempotent)
  --update                 Update app code + units and restart (idempotent)
  --admin-user NAME        Admin username (default: existing, else "admin")
  --admin-password PASS    Admin password (default: prompt, else generated)
  --domain DOMAIN          Public hostname (default: netflow.icdp.ir)
  --port PORT              Local app port behind nginx (default: 8090)
  --nflow-dir PATH         nfcapd capture dir (default: existing env value,
                           else /data/nfsen-ng/live/Cisco7606)
  -h, --help               Show this help

Generated credentials are written to /root/netflow-panel-credentials.txt
(mode 600) and are never printed. Database credentials live only in
/etc/netflow-panel.env (mode 600). Package output is logged to
/var/log/netflow-panel-install.log. nfsen-ng / nfcapd data is never
deleted or modified.
EOF
}

# ---------------------------------------------------------------- arguments
while [ $# -gt 0 ]; do
    case "$1" in
        --repair) MODE="repair"; shift ;;
        --update) MODE="update"; shift ;;
        --admin-user)     [ $# -ge 2 ] || { fail "--admin-user needs a value"; exit 2; }
                          ADMIN_USER_ARG="$2"; shift 2 ;;
        --admin-password) [ $# -ge 2 ] || { fail "--admin-password needs a value"; exit 2; }
                          ADMIN_PASSWORD_ARG="$2"; shift 2 ;;
        --domain)         [ $# -ge 2 ] || { fail "--domain needs a value"; exit 2; }
                          DOMAIN="$2"; shift 2 ;;
        --port)           [ $# -ge 2 ] || { fail "--port needs a value"; exit 2; }
                          PORT="$2"; shift 2 ;;
        --nflow-dir)      [ $# -ge 2 ] || { fail "--nflow-dir needs a value"; exit 2; }
                          NFLOW_DIR_ARG="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) fail "Unknown option: $1"; usage >&2; exit 2 ;;
    esac
done

case "$PORT" in
    ''|*[!0-9]*) fail "Invalid --port: ${PORT}"; exit 2 ;;
esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
    fail "Invalid --port: ${PORT}"; exit 2
fi
if ! printf '%s' "$DOMAIN" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'; then
    fail "Invalid --domain: ${DOMAIN}"; exit 2
fi

# ---------------------------------------------------------------- preflight
if [ "$(id -u)" -ne 0 ]; then
    fail "This installer must run as root: sudo ./install.sh"
    exit 1
fi

touch "$INSTALL_LOG" 2>/dev/null || true
chmod 600 "$INSTALL_LOG" 2>/dev/null || true

OS_ID=""; OS_NAME="unknown"; OS_VERSION=""
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_ID="${ID:-}"; OS_NAME="${PRETTY_NAME:-${NAME:-unknown}}"; OS_VERSION="${VERSION_ID:-}"
fi
case "$OS_ID" in
    ubuntu|debian) ;;
    *) die "Unsupported OS '${OS_ID:-unknown}'. This installer supports Ubuntu and Debian only." ;;
esac

if [ ! -f "${SCRIPT_DIR}/app/server.py" ] || [ ! -f "${SCRIPT_DIR}/app/collector.py" ]; then
    die "app/server.py and app/collector.py not found next to install.sh (${SCRIPT_DIR}). Run the installer from the project checkout."
fi

printf '============================================================\n'
printf ' %s installer (%s)\n' "$APP_NAME" "$MODE"
printf ' OS: %s | Kernel: %s | Arch: %s\n' "$OS_NAME" "$(uname -r)" "$(uname -m)"
printf ' Domain: %s -> 127.0.0.1:%s | Log: %s\n' "$DOMAIN" "$PORT" "$INSTALL_LOG"
printf '============================================================\n'
log_line "=== ${APP_NAME} installer mode=${MODE} domain=${DOMAIN} port=${PORT} os=${OS_ID} ${OS_VERSION} ==="

# ------------------------------------------------------- existing env state
declare -A EXISTING=()
EXISTING_INSTALL=0
if [ -f "$ENV_FILE" ]; then
    EXISTING_INSTALL=1
    while IFS='=' read -r key value; do
        case "$key" in ''|'#'*) continue ;; esac
        value="${value%\"}"; value="${value#\"}"
        EXISTING["$key"]="$value"
    done <"$ENV_FILE"
    info "Existing installation detected; secrets and data will be preserved."
fi

# ---------------------------------------------------------------- packages
# Present components are skipped; only missing packages are installed.
step "Checking required components (python3, MySQL, nginx, nfdump, PyMySQL)"

have_python3() {
    command -v python3 >/dev/null 2>&1 && \
        python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null
}
have_mysql()  { command -v mysql >/dev/null 2>&1 && { command -v mysqld >/dev/null 2>&1 || command -v mariadbd >/dev/null 2>&1; }; }
have_nginx()  { command -v nginx >/dev/null 2>&1; }
have_nfdump() { command -v nfdump >/dev/null 2>&1 && command -v nfcapd >/dev/null 2>&1; }
have_pymysql(){ have_python3 && { python3 -c 'import pymysql' >/dev/null 2>&1 || PYTHONPATH="${SCRIPT_DIR}/vendor" python3 -c 'import pymysql' >/dev/null 2>&1; }; }
have_curl()   { command -v curl >/dev/null 2>&1; }

MISSING_PKGS=()
check_component() { # label check-fn package
    if "$2"; then
        ok "$1 already present - skipped"
        log_line "component present, skipped: $1"
    else
        warn "$1 missing - will install package: $3"
        log_line "component missing: $1 (package $3)"
        MISSING_PKGS+=("$3")
    fi
}
check_component "python3 (>=3.9)" have_python3 python3
check_component "MySQL server"    have_mysql   mysql-server
check_component "nginx"           have_nginx   nginx
check_component "nfdump/nfcapd"   have_nfdump  nfdump
check_component "PyMySQL (bundled vendor/)" have_pymysql python3-pymysql
check_component "curl"            have_curl    curl

if [ "${#MISSING_PKGS[@]}" -gt 0 ]; then
    step "Installing missing packages: ${MISSING_PKGS[*]} (output in log)"
    export DEBIAN_FRONTEND=noninteractive
    # Iran/sanctions friendly: short timeouts, then Iran mirrors fallback.
    APT_OPTS="-o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 -o Acquire::Retries=1"
    if ! apt-get $APT_OPTS update >>"$INSTALL_LOG" 2>&1; then
        warn "Default apt sources unreachable - trying Iran mirrors"
        CODENAME="$(. /etc/os-release 2>/dev/null; echo "${VERSION_CODENAME:-}")"
        for MIRROR in https://mirror.arvancloud.ir/ubuntu https://ubuntu.shatel.ir/ubuntu https://mirror.aminidc.com/ubuntu; do
            [ -n "$CODENAME" ] || break
            printf 'deb %s %s main universe\ndeb %s %s-updates main universe\ndeb %s %s-security main universe\n' \
                "$MIRROR" "$CODENAME" "$MIRROR" "$CODENAME" "$MIRROR" "$CODENAME" > /tmp/netflow-iran-mirror.list
            if apt-get $APT_OPTS -o Dir::Etc::sourcelist=/tmp/netflow-iran-mirror.list -o Dir::Etc::sourceparts=- update >>"$INSTALL_LOG" 2>&1; then
                export APT_MIRROR_OPTS="-o Dir::Etc::sourcelist=/tmp/netflow-iran-mirror.list -o Dir::Etc::sourceparts=-"
                ok "Using Iran apt mirror: $MIRROR"
                break
            fi
        done
    fi
    apt-get ${APT_OPTS} ${APT_MIRROR_OPTS:-} update >>"$INSTALL_LOG" 2>&1 || die "apt-get update failed (default sources and Iran mirrors unreachable)."
    if ! apt-get ${APT_OPTS:-} ${APT_MIRROR_OPTS:-} install -y --no-install-recommends "${MISSING_PKGS[@]}" >>"$INSTALL_LOG" 2>&1; then
        # Debian ships MariaDB as the default MySQL; retry with the
        # distribution default server package if mysql-server failed.
        RETRY_PKGS=()
        swapped=0
        for pkg in "${MISSING_PKGS[@]}"; do
            if [ "$pkg" = "mysql-server" ]; then
                RETRY_PKGS+=("default-mysql-server"); swapped=1
            else
                RETRY_PKGS+=("$pkg")
            fi
        done
        if [ "$swapped" -eq 1 ]; then
            warn "mysql-server unavailable - retrying with default-mysql-server"
            apt-get ${APT_OPTS:-} ${APT_MIRROR_OPTS:-} install -y --no-install-recommends "${RETRY_PKGS[@]}" >>"$INSTALL_LOG" 2>&1 \
                || die "Package installation failed."
        else
            die "Package installation failed."
        fi
    fi
    ok "Packages installed"
else
    ok "All required components already present - nothing to install"
fi

have_python3  || die "python3 still missing after package step."
have_mysql    || die "MySQL server still missing after package step."
have_nginx    || die "nginx still missing after package step."
have_nfdump   || die "nfdump/nfcapd still missing after package step."
have_pymysql  || die "PyMySQL still missing after package step (python3 -c 'import pymysql' fails)."

# ------------------------------------------------------------- user and dirs
step "Creating service user and directories"
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER" >>"$INSTALL_LOG" 2>&1 \
        || die "Failed to create system user ${SERVICE_USER}."
    ok "System user '${SERVICE_USER}' created"
else
    ok "System user '${SERVICE_USER}' already exists - skipped"
fi
mkdir -p "$INSTALL_DIR" "$LIB_DIR" "$DATA_DIR" "$LOG_DIR" "$BACKUP_DIR" \
    || die "Failed to create install directories."
chown "${SERVICE_USER}:${SERVICE_USER}" "$DATA_DIR" "$LOG_DIR"
chmod 750 "$DATA_DIR" "$LOG_DIR"
chmod 700 "$BACKUP_DIR"
ok "Directories ready (${INSTALL_DIR}, ${DATA_DIR}, ${LOG_DIR})"

# ------------------------------------------------------------------ app copy
step "Installing application files to ${INSTALL_DIR}"
if [ -d "${INSTALL_DIR}/app" ]; then
    BACKUP_APP="${BACKUP_DIR}/app-${TIMESTAMP}"
    mkdir -p "$BACKUP_APP"
    cp -a "${INSTALL_DIR}/app" "${INSTALL_DIR}/static" "$BACKUP_APP/" >>"$INSTALL_LOG" 2>&1 || true
    info "Previous app backed up to ${BACKUP_APP} (rollback: copy it back and restart netflow-panel)"
    log_line "previous app backed up to ${BACKUP_APP}"
fi
# Copy the project tree; deploy/, tests/ and VCS data stay out of /opt.
# Nothing outside INSTALL_DIR is touched - in particular nfsen-ng data
# and nfcapd captures are never deleted or modified by this installer.
rm -rf "${INSTALL_DIR}/app" "${INSTALL_DIR}/static"
if ! tar -C "$SCRIPT_DIR" \
        --exclude='./.git' --exclude='./deploy' --exclude='./tests' \
        --exclude='./__pycache__' --exclude='*/__pycache__' \
        --exclude='./install.sh' \
        -cf - . 2>>"$INSTALL_LOG" | tar -C "$INSTALL_DIR" -xf - 2>>"$INSTALL_LOG"; then
    die "Failed to copy application files to ${INSTALL_DIR}."
fi
chown -R "root:${SERVICE_USER}" "$INSTALL_DIR"
find "$INSTALL_DIR" -type d -exec chmod 750 {} +
find "$INSTALL_DIR" -type f -exec chmod 640 {} +
ok "Application installed (entry: python3 -m app.server, collector: python3 -m app.collector)"

# ------------------------------------------------------------- admin account
# Resolution order: --admin-* args > interactive prompt (first install)
# > existing env value (repair/update) > generated password.
ADMIN_USER="${ADMIN_USER_ARG:-${EXISTING[NETFLOW_ADMIN_USER]:-}}"
ADMIN_PASSWORD=""
ADMIN_PASSWORD_SOURCE="preserved"   # preserved | explicit | generated

if [ -n "$ADMIN_PASSWORD_ARG" ]; then
    ADMIN_PASSWORD="$ADMIN_PASSWORD_ARG"
    ADMIN_PASSWORD_SOURCE="explicit"
elif [ "$EXISTING_INSTALL" -eq 0 ] && [ -t 0 ]; then
    if [ -z "$ADMIN_USER" ]; then
        printf 'Admin username [admin]: '
        read -r ADMIN_USER || ADMIN_USER=""
        [ -n "$ADMIN_USER" ] || ADMIN_USER="admin"
    fi
    printf 'Admin password (empty = generate a strong one): '
    read -rs ADMIN_PASSWORD || ADMIN_PASSWORD=""
    printf '\n'
    if [ -n "$ADMIN_PASSWORD" ]; then
        printf 'Repeat admin password: '
        read -rs ADMIN_PASSWORD_CONFIRM || ADMIN_PASSWORD_CONFIRM=""
        printf '\n'
        [ "$ADMIN_PASSWORD" = "$ADMIN_PASSWORD_CONFIRM" ] || die "Admin passwords do not match."
        ADMIN_PASSWORD_SOURCE="explicit"
    fi
fi
[ -n "$ADMIN_USER" ] || ADMIN_USER="admin"

if [ -z "$ADMIN_PASSWORD" ]; then
    if [ -n "${EXISTING[NETFLOW_ADMIN_PASSWORD]:-}" ]; then
        ADMIN_PASSWORD="${EXISTING[NETFLOW_ADMIN_PASSWORD]}"
        ADMIN_PASSWORD_SOURCE="preserved"
    else
        ADMIN_PASSWORD="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)"
        [ "${#ADMIN_PASSWORD}" -eq 24 ] || die "Failed to generate admin password."
        ADMIN_PASSWORD_SOURCE="generated"
    fi
fi

if ! printf '%s' "$ADMIN_USER" | grep -Eq '^[A-Za-z0-9_.-]{1,64}$'; then
    die "Invalid admin username '${ADMIN_USER}' (allowed: letters, digits, _ . -)."
fi
if [ "$ADMIN_PASSWORD_SOURCE" = "explicit" ]; then
    if [ "${#ADMIN_PASSWORD}" -lt 8 ]; then
        die "Admin password must be at least 8 characters."
    fi
    case "$ADMIN_PASSWORD" in
        *[[:space:]]*|*'"'*|*"'"*|*'\'*|*'$'*|*'`'*|*'#'*)
            die "Admin password must not contain whitespace or any of: \" ' \\ \$ \` # (env-file safety)." ;;
    esac
fi
ok "Admin account: ${ADMIN_USER} (password source: ${ADMIN_PASSWORD_SOURCE})"

# --------------------------------------------------------------------- MySQL
step "Preparing MySQL database '${DB_NAME}' and user '${DB_USER}'"
MYSQL_UNIT=""
for unit in mysql.service mariadb.service; do
    if systemctl list-unit-files "$unit" --no-legend 2>/dev/null | grep -q "^${unit}"; then
        MYSQL_UNIT="$unit"; break
    fi
done
if [ -n "$MYSQL_UNIT" ]; then
    systemctl enable --now "$MYSQL_UNIT" >>"$INSTALL_LOG" 2>&1 \
        || warn "Could not enable/start ${MYSQL_UNIT} via systemd - checking if MySQL answers anyway"
else
    warn "No mysql/mariadb systemd unit found - checking if MySQL answers anyway"
fi

# Database password resolution: MYSQL_PASSWORD / NETFLOW_DB_PASSWORD
# environment (operator-created db/user) > existing env file > generated.
DB_PASSWORD="${MYSQL_PASSWORD:-${NETFLOW_DB_PASSWORD:-${EXISTING[MYSQL_PASSWORD]:-}}}"
DB_PASSWORD_FROM_ENV=0
[ -n "${MYSQL_PASSWORD:-${NETFLOW_DB_PASSWORD:-}}" ] && DB_PASSWORD_FROM_ENV=1

# 1) If the app database/user already work (operator created them),
#    root is not needed at all - skip it.
app_db_works() {
    [ -n "$DB_PASSWORD" ] || return 1
    MYSQL_PWD="$DB_PASSWORD" mysql -h "$DB_HOST" -u "$DB_USER" \
        -e "USE \`${DB_NAME}\`; SELECT 1" >/dev/null 2>&1 || \
    MYSQL_PWD="$DB_PASSWORD" mysql -u "$DB_USER" \
        -e "USE \`${DB_NAME}\`; SELECT 1" >/dev/null 2>&1
}

if app_db_works; then
    ok "Existing database '${DB_NAME}' and user '${DB_USER}' verified - MySQL root not needed"
else
    # 2) Root via local socket (auth_socket), else prompt / env password.
    MYSQL_READY=0
    MYSQL_ROOT_PWD="${MYSQL_ROOT_PASSWORD:-}"
    for _ in $(seq 1 15); do
        if mysql -u root -e 'SELECT 1' >/dev/null 2>&1; then MYSQL_READY=1; break; fi
        if [ -n "$MYSQL_ROOT_PWD" ] && MYSQL_PWD="$MYSQL_ROOT_PWD" mysql -u root -e 'SELECT 1' >/dev/null 2>&1; then
            MYSQL_READY=1; break
        fi
        sleep 2
    done
    if [ "$MYSQL_READY" -ne 1 ] && [ -t 0 ]; then
        printf 'MySQL root password (needed once to create database/user): '
        read -rs MYSQL_ROOT_PWD || MYSQL_ROOT_PWD=""
        printf '\n'
        if [ -n "$MYSQL_ROOT_PWD" ] && MYSQL_PWD="$MYSQL_ROOT_PWD" mysql -u root -e 'SELECT 1' >/dev/null 2>&1; then
            MYSQL_READY=1
        fi
    fi
    [ "$MYSQL_READY" -eq 1 ] || die "MySQL root login failed (socket and password). Create the database/user manually, then re-run with: MYSQL_PASSWORD='<db password>' sudo -E bash install.sh"
    mysql_root() {
        if [ -n "${MYSQL_ROOT_PWD:-}" ]; then
            MYSQL_PWD="$MYSQL_ROOT_PWD" mysql -u root "$@"
        else
            mysql -u root "$@"
        fi
    }
    if [ -z "$DB_PASSWORD" ]; then
        DB_PASSWORD="$(head -c 48 /dev/urandom | od -An -tx1 | tr -d '"')"
        [ "${#DB_PASSWORD}" -eq 48 ] || die "Failed to generate database password."
        info "Generated a new database password (stored only in ${ENV_FILE})"
    elif [ "$DB_PASSWORD_FROM_ENV" -eq 1 ]; then
        info "Using database password from environment (stored only in ${ENV_FILE})"
    else
        info "Reusing existing database password from ${ENV_FILE}"
    fi
    # DB_PASSWORD passed via stdin SQL, never logged or printed.
    if ! mysql_root >>"$INSTALL_LOG" 2>&1 <<SQL
CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '${DB_USER}'@'127.0.0.1' IDENTIFIED BY '${DB_PASSWORD}';
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASSWORD}';
ALTER USER '${DB_USER}'@'127.0.0.1' IDENTIFIED BY '${DB_PASSWORD}';
ALTER USER '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASSWORD}';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'127.0.0.1';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';
FLUSH PRIVILEGES;
SQL
then
        die "Failed to create database/user in MySQL."
    fi
    ok "MySQL database and user ready (password stored only in ${ENV_FILE}, mode 600)"
fi
# Interface names live in netflow_meta.interfaces (nfsen-traffic-api):
# grant read-only access when that database exists; never fatal.
if command -v mysql >/dev/null 2>&1; then
    mysql_root >>"$INSTALL_LOG" 2>&1 <<SQL || warn "netflow_meta read grant skipped (interface names will fall back to ifindex)"
GRANT SELECT ON netflow_meta.interfaces TO '${DB_USER}'@'127.0.0.1';
GRANT SELECT ON netflow_meta.interfaces TO '${DB_USER}'@'localhost';
FLUSH PRIVILEGES;
SQL
fi

# ------------------------------------------------------------------ env file
step "Writing ${ENV_FILE} (mode 600)"
NFLOW_DIR="${NFLOW_DIR_ARG:-${EXISTING[NFLOW_DIR]:-/data/nfsen-ng/live/Cisco7606}}"
case "$NFLOW_DIR" in
    *'"'*|*'\'*|*'$'*|*'`'*) die "Invalid --nflow-dir path: ${NFLOW_DIR}" ;;
esac
if [ ! -d "$NFLOW_DIR" ]; then
    warn "Capture directory ${NFLOW_DIR} does not exist yet - collector will idle until nfsen-ng creates it"
fi

env_value() { # key default -> existing value or default
    local v="${EXISTING[$1]:-}"
    [ -n "$v" ] && printf '%s' "$v" || printf '%s' "$2"
}

ENV_TMP="$(mktemp /etc/.netflow-panel.env.XXXXXX)" || die "Failed to create temporary env file."
{
    printf '# NetFlow Panel environment - managed by install.sh. Mode 600: contains secrets.\n'
    printf 'NETFLOW_PORT="%s"\n' "$PORT"
    printf 'NETFLOW_DOMAIN="%s"\n' "$DOMAIN"
    printf 'NETFLOW_ADMIN_USER="%s"\n' "$ADMIN_USER"
    printf 'NETFLOW_ADMIN_PASSWORD="%s"\n' "$ADMIN_PASSWORD"
    printf 'MYSQL_HOST="%s"\n' "$DB_HOST"
    printf 'MYSQL_DB="%s"\n' "$DB_NAME"
    printf 'MYSQL_USER="%s"\n' "$DB_USER"
    printf 'MYSQL_PASSWORD="%s"\n' "$DB_PASSWORD"
    printf 'NFLOW_DIR="%s"\n' "$NFLOW_DIR"
    printf 'EXPORTER_IP="%s"\n' "$(env_value EXPORTER_IP 172.16.1.233)"
    printf 'ROUTER_NAME="%s"\n' "$(env_value ROUTER_NAME Cisco7606)"
    # Import nfsen-traffic-api connection (root reads its env here;
    # the panel service user cannot read that 600 root file live).
    NFSEN_ENV="/etc/nfsen-traffic-api.env"
    if [ -r "$NFSEN_ENV" ]; then
        NFSEN_TOKEN="$(sed -n 's/^API_TOKEN=//p' "$NFSEN_ENV" | head -1 | tr -d '"')"
        META_USER="$(sed -n 's/^MYSQL_USER=//p' "$NFSEN_ENV" | head -1 | tr -d '"')"
        META_PASS="$(sed -n 's/^MYSQL_PASSWORD=//p' "$NFSEN_ENV" | head -1 | tr -d '"')"
        [ -n "$NFSEN_TOKEN" ] && printf 'NFSEN_API_TOKEN="%s"\n' "$NFSEN_TOKEN"
        [ -n "$META_USER" ] && printf 'META_MYSQL_USER="%s"\n' "$META_USER"
        [ -n "$META_PASS" ] && printf 'META_MYSQL_PASSWORD="%s"\n' "$META_PASS"
        printf 'META_MYSQL_HOST="127.0.0.1"\n'
    fi
    printf 'NFDUMP_BIN="%s"\n' "$(env_value NFDUMP_BIN nfdump)"
    printf 'NETFLOW_DISK_WARN_PERCENT="%s"\n' "$(env_value NETFLOW_DISK_WARN_PERCENT 85)"
    printf 'NETFLOW_DISK_CRITICAL_PERCENT="%s"\n' "$(env_value NETFLOW_DISK_CRITICAL_PERCENT 92)"
    printf 'NETFLOW_NFCAPD_STALE_MINUTES="%s"\n' "$(env_value NETFLOW_NFCAPD_STALE_MINUTES 20)"
    # Preserve unknown operator keys from a previous env file.
    for key in "${!EXISTING[@]}"; do
        case "$key" in
            NETFLOW_PORT|NETFLOW_DOMAIN|NETFLOW_ADMIN_USER|NETFLOW_ADMIN_PASSWORD|\
            MYSQL_HOST|MYSQL_DB|MYSQL_USER|MYSQL_PASSWORD|NFLOW_DIR|EXPORTER_IP|ROUTER_NAME|NFDUMP_BIN|NFSEN_API_TOKEN|META_MYSQL_USER|META_MYSQL_PASSWORD|META_MYSQL_HOST|\
            NETFLOW_DISK_WARN_PERCENT|NETFLOW_DISK_CRITICAL_PERCENT|\
            NETFLOW_NFCAPD_STALE_MINUTES) ;;
            *) printf '%s="%s"\n' "$key" "${EXISTING[$key]}" ;;
        esac
    done
} >"$ENV_TMP" || { rm -f "$ENV_TMP"; die "Failed to write env file."; }
chmod 600 "$ENV_TMP"
chown root:root "$ENV_TMP"
mv "$ENV_TMP" "$ENV_FILE" || die "Failed to install ${ENV_FILE}."
ok "${ENV_FILE} written (root:root, mode 600, secrets never printed)"

# ------------------------------------------- schema init + admin upsert
# Uses the app's own schema (app.db) so installer and app never drift.
# Schema init always runs (idempotent); admin upsert only when the
# password is explicit/generated, so --repair never resets it.
step "Initialising database schema and admin account '${ADMIN_USER}'"
if ! NETFLOW_UPSERT_ADMIN="$([ "$ADMIN_PASSWORD_SOURCE" != preserved ] && echo 1 || echo 0)" python3 - >>"$INSTALL_LOG" 2>&1 <<'PYEOF'
import os, sys
# Load the env file written by the installer (no secrets in argv/log).
for line in open("/etc/netflow-panel.env"):
    line = line.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, value = line.split("=", 1)
    os.environ[key.strip()] = value.strip().strip('"')
os.environ.pop("NETFLOW_DB", None)  # production is MySQL, never SQLite
sys.path.insert(0, "/opt/netflow-panel")
from app.db import DB, hash_password, now
db = DB()
db.init()
if os.environ.get("NETFLOW_UPSERT_ADMIN") == "1":
  db.q(
    "INSERT INTO users(username,password_hash,role,active,created_at) "
    "VALUES (?,?,?,1,?) "
    "ON DUPLICATE KEY UPDATE password_hash=VALUES(password_hash), "
    "role='admin', active=1",
    (os.environ["NETFLOW_ADMIN_USER"],
     hash_password(os.environ["NETFLOW_ADMIN_PASSWORD"]), "admin", now()),
)
print("schema initialised, admin account upserted")
PYEOF
then
    die "Database schema/admin initialisation failed."
fi
ok "Schema ready, admin '${ADMIN_USER}' can log in"

if [ "$ADMIN_PASSWORD_SOURCE" = "generated" ]; then
    ( umask 077
      {
          printf 'NetFlow Panel admin credentials (generated %s)\n' "$(date '+%Y-%m-%d %H:%M:%S')"
          printf 'URL:      http://%s/\n' "$DOMAIN"
          printf 'Username: %s\n' "$ADMIN_USER"
          printf 'Password: %s\n' "$ADMIN_PASSWORD"
      } >"$CREDENTIALS_FILE" )
    chmod 600 "$CREDENTIALS_FILE"
    chown root:root "$CREDENTIALS_FILE"
    ok "Generated admin password written to ${CREDENTIALS_FILE} (mode 600, not printed)"
fi

# ------------------------------------------------------- deploy file install
# Prefers deploy/ next to install.sh; falls back to embedded copies so a
# lone install.sh still works. Keep deploy/ and the embedded copies in
# sync when editing.
install_deploy_file() { # name dest mode
    local name="$1" dest="$2" mode="$3"
    if [ -f "${SCRIPT_DIR}/deploy/${name}" ]; then
        install -m "$mode" "${SCRIPT_DIR}/deploy/${name}" "$dest" >>"$INSTALL_LOG" 2>&1 \
            || die "Failed to install deploy/${name} to ${dest}."
        return 0
    fi
    case "$name" in
        netflow-panel.service)
            cat >"$dest" <<'EOF_EMBEDDED'
[Unit]
Description=NetFlow Panel web service
Documentation=file:///opt/netflow-panel/README.md
After=network.target mysql.service mariadb.service
Wants=network.target

[Service]
Type=simple
User=netflow
Group=netflow
WorkingDirectory=/opt/netflow-panel
Environment=PYTHONPATH=/opt/netflow-panel/vendor
EnvironmentFile=/etc/netflow-panel.env
ExecStart=/usr/bin/python3 -m app.server
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
LimitNOFILE=8192
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/netflow-panel /var/log/netflow-panel
StandardOutput=journal
StandardError=journal
SyslogIdentifier=netflow-panel

[Install]
WantedBy=multi-user.target
EOF_EMBEDDED
            ;;
        netflow-collector.service)
            cat >"$dest" <<'EOF_EMBEDDED'
[Unit]
Description=NetFlow Panel collector (aggregate nfcapd files into MySQL)
Documentation=file:///opt/netflow-panel/README.md
After=network.target mysql.service mariadb.service
Wants=network.target

[Service]
Type=oneshot
User=netflow
Group=netflow
WorkingDirectory=/opt/netflow-panel
Environment=PYTHONPATH=/opt/netflow-panel/vendor
EnvironmentFile=/etc/netflow-panel.env
ExecStart=/usr/bin/python3 -m app.collector
TimeoutStartSec=600
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/netflow-panel /var/log/netflow-panel
StandardOutput=journal
StandardError=journal
SyslogIdentifier=netflow-collector
EOF_EMBEDDED
            ;;
        netflow-collector.timer)
            cat >"$dest" <<'EOF_EMBEDDED'
[Unit]
Description=Run NetFlow Panel collector every 3 minutes
Documentation=file:///opt/netflow-panel/README.md

[Timer]
OnBootSec=2min
OnUnitActiveSec=3min
AccuracySec=10s
Persistent=true
Unit=netflow-collector.service

[Install]
WantedBy=timers.target
EOF_EMBEDDED
            ;;
        netflow-disk-guard.service)
            cat >"$dest" <<'EOF_EMBEDDED'
[Unit]
Description=NetFlow Panel disk guard (panel-owned files only, never nfcapd data)
Documentation=file:///opt/netflow-panel/README.md
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/usr/local/lib/netflow-panel/netflow-disk-guard.sh
TimeoutStartSec=300
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
StandardOutput=journal
StandardError=journal
SyslogIdentifier=netflow-disk-guard
EOF_EMBEDDED
            ;;
        netflow-disk-guard.timer)
            cat >"$dest" <<'EOF_EMBEDDED'
[Unit]
Description=Run NetFlow Panel disk guard every 15 minutes
Documentation=file:///opt/netflow-panel/README.md

[Timer]
OnBootSec=5min
OnUnitActiveSec=15min
AccuracySec=1min
Persistent=true
Unit=netflow-disk-guard.service

[Install]
WantedBy=timers.target
EOF_EMBEDDED
            ;;
        netflow-nfcapd-watchdog.service)
            cat >"$dest" <<'EOF_EMBEDDED'
[Unit]
Description=NetFlow Panel nfcapd watchdog (restart collection service if down)
Documentation=file:///opt/netflow-panel/README.md
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/lib/netflow-panel/netflow-nfcapd-watchdog.sh
TimeoutStartSec=180
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
StandardOutput=journal
StandardError=journal
SyslogIdentifier=netflow-nfcapd-watchdog
EOF_EMBEDDED
            ;;
        netflow-nfcapd-watchdog.timer)
            cat >"$dest" <<'EOF_EMBEDDED'
[Unit]
Description=Run NetFlow Panel nfcapd watchdog every 5 minutes
Documentation=file:///opt/netflow-panel/README.md

[Timer]
OnBootSec=3min
OnUnitActiveSec=5min
AccuracySec=30s
Persistent=true
Unit=netflow-nfcapd-watchdog.service

[Install]
WantedBy=timers.target
EOF_EMBEDDED
            ;;
        netflow-disk-guard.sh)
            cat >"$dest" <<'EOF_EMBEDDED'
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
EOF_EMBEDDED
            ;;
        netflow-nfcapd-watchdog.sh)
            cat >"$dest" <<'EOF_EMBEDDED'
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
EOF_EMBEDDED
            ;;
        netflow-panel.logrotate)
            cat >"$dest" <<'EOF_EMBEDDED'
/var/log/netflow-panel/*.log {
    weekly
    rotate 8
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
    su root root
}
EOF_EMBEDDED
            ;;
        nginx-netflow.icdp.ir.conf.template)
            cat >"$dest" <<'EOF_EMBEDDED'
# NetFlow Panel - nginx reverse proxy
# Managed by install.sh (NetFlow Panel). Domain/port placeholders
# are substituted at install time; the TLS placeholder line is replaced
# with an HTTPS server block when the previous vhost had a certificate,
# and with nothing otherwise.
# Rollback: the previous vhost is backed up under
# /var/backups/netflow-panel/ before this file is written (see README.md).

server {
    listen 80;
    listen [::]:80;
    server_name __DOMAIN__;

    client_max_body_size 16m;

    access_log /var/log/nginx/netflow-panel.access.log;
    error_log  /var/log/nginx/netflow-panel.error.log;

    location / {
        proxy_pass http://127.0.0.1:__PORT__;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";
        proxy_connect_timeout 10s;
        proxy_read_timeout 120s;
        proxy_send_timeout 120s;
    }

    location = /favicon.ico {
        log_not_found off;
        access_log off;
    }
}
__TLS_BLOCK__
EOF_EMBEDDED
            ;;
        *) die "Unknown deploy file: ${name}" ;;
    esac
    chmod "$mode" "$dest" || die "Failed to chmod ${dest}."
}

step "Installing systemd units, guard/watchdog scripts and logrotate"
for unit in netflow-panel.service netflow-collector.service netflow-collector.timer \
            netflow-disk-guard.service netflow-disk-guard.timer \
            netflow-nfcapd-watchdog.service netflow-nfcapd-watchdog.timer; do
    install_deploy_file "$unit" "/etc/systemd/system/${unit}" 644
done
install_deploy_file netflow-disk-guard.sh      "${LIB_DIR}/netflow-disk-guard.sh" 755
install_deploy_file netflow-nfcapd-watchdog.sh "${LIB_DIR}/netflow-nfcapd-watchdog.sh" 755
install_deploy_file netflow-panel.logrotate    /etc/logrotate.d/netflow-panel 644
ok "Units installed (panel, collector 3min timer, disk-guard, nfcapd watchdog)"

# --------------------------------------------------------------------- nginx
step "Configuring nginx vhost ${DOMAIN} -> 127.0.0.1:${PORT}"
NGINX_AVAILABLE="/etc/nginx/sites-available/${DOMAIN}"
NGINX_ENABLED="/etc/nginx/sites-enabled/${DOMAIN}"
mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled

NGINX_BACKUP=""
TLS_CERT=""; TLS_KEY=""
if [ -f "$NGINX_AVAILABLE" ]; then
    NGINX_BACKUP="${BACKUP_DIR}/nginx-${DOMAIN}-${TIMESTAMP}.conf"
    cp -a "$NGINX_AVAILABLE" "$NGINX_BACKUP" || die "Failed to back up existing nginx vhost."
    info "Existing vhost backed up to ${NGINX_BACKUP}"
    info "Rollback: cp ${NGINX_BACKUP} ${NGINX_AVAILABLE} && nginx -t && systemctl reload nginx"
    log_line "nginx vhost backed up to ${NGINX_BACKUP}"
    # Preserve an existing TLS certificate in the new vhost.
    TLS_CERT="$(sed -n 's/^[[:space:]]*ssl_certificate[[:space:]]\+\([^;]*\);.*/\1/p' "$NGINX_BACKUP" | head -n 1)"
    TLS_KEY="$(sed -n 's/^[[:space:]]*ssl_certificate_key[[:space:]]\+\([^;]*\);.*/\1/p' "$NGINX_BACKUP" | head -n 1)"
    if [ -n "$TLS_CERT" ] && [ -n "$TLS_KEY" ] && [ -f "$TLS_CERT" ] && [ -f "$TLS_KEY" ]; then
        info "Existing TLS certificate preserved (${TLS_CERT})"
    else
        TLS_CERT=""; TLS_KEY=""
    fi
fi
if [ -f "$NGINX_ENABLED" ] && [ ! -L "$NGINX_ENABLED" ]; then
    cp -a "$NGINX_ENABLED" "${BACKUP_DIR}/nginx-enabled-${DOMAIN}-${TIMESTAMP}.conf" || true
fi

NGINX_TEMPLATE_TMP="$(mktemp /tmp/netflow-nginx-template.XXXXXX)" || die "mktemp failed."
install_deploy_file nginx-netflow.icdp.ir.conf.template "$NGINX_TEMPLATE_TMP" 644

NGINX_TMP="$(mktemp /etc/nginx/sites-available/.netflow.XXXXXX)" || die "mktemp failed."
if ! DOMAIN="$DOMAIN" PORT="$PORT" TLS_CERT="$TLS_CERT" TLS_KEY="$TLS_KEY" \
     TEMPLATE="$NGINX_TEMPLATE_TMP" OUT="$NGINX_TMP" python3 - >>"$INSTALL_LOG" 2>&1 <<'PYEOF'
import os
tpl = open(os.environ["TEMPLATE"]).read()
domain, port = os.environ["DOMAIN"], os.environ["PORT"]
cert, key = os.environ.get("TLS_CERT", ""), os.environ.get("TLS_KEY", "")
tls_block = ""
if cert and key:
    tls_block = """
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name %s;

    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;

    client_max_body_size 16m;

    access_log /var/log/nginx/netflow-panel.access.log;
    error_log  /var/log/nginx/netflow-panel.error.log;

    location / {
        proxy_pass http://127.0.0.1:%s;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";
        proxy_connect_timeout 10s;
        proxy_read_timeout 120s;
        proxy_send_timeout 120s;
    }
}
""" % (domain, cert, key, port)
out = (tpl.replace("__DOMAIN__", domain)
          .replace("__PORT__", port)
          .replace("\n__TLS_BLOCK__\n", "\n" + tls_block + "\n"))
open(os.environ["OUT"], "w").write(out)
PYEOF
then
    rm -f "$NGINX_TEMPLATE_TMP" "$NGINX_TMP"
    die "Failed to render nginx vhost from template."
fi
rm -f "$NGINX_TEMPLATE_TMP"
chmod 644 "$NGINX_TMP"
mv "$NGINX_TMP" "$NGINX_AVAILABLE" || die "Failed to write ${NGINX_AVAILABLE}."
ln -sfn "$NGINX_AVAILABLE" "$NGINX_ENABLED" || die "Failed to enable nginx vhost."

if ! nginx -t >>"$INSTALL_LOG" 2>&1; then
    fail "nginx configuration test failed - rolling back vhost"
    if [ -n "$NGINX_BACKUP" ]; then
        cp -a "$NGINX_BACKUP" "$NGINX_AVAILABLE"
        ln -sfn "$NGINX_AVAILABLE" "$NGINX_ENABLED"
        info "Previous vhost restored from ${NGINX_BACKUP}"
    else
        rm -f "$NGINX_AVAILABLE" "$NGINX_ENABLED"
        info "New vhost removed (there was no previous vhost)"
    fi
    nginx -t >>"$INSTALL_LOG" 2>&1 && systemctl reload nginx >>"$INSTALL_LOG" 2>&1 || true
    die "nginx -t failed; vhost rolled back. See ${INSTALL_LOG}."
fi
systemctl enable nginx >>"$INSTALL_LOG" 2>&1 || true
if systemctl is-active --quiet nginx; then
    systemctl reload nginx >>"$INSTALL_LOG" 2>&1 || die "nginx reload failed."
else
    systemctl start nginx >>"$INSTALL_LOG" 2>&1 || die "nginx start failed."
fi
ok "nginx vhost ${DOMAIN} active (reverse proxy to 127.0.0.1:${PORT})"
[ -n "$NGINX_BACKUP" ] && info "Rollback note: previous vhost at ${NGINX_BACKUP} (cp it back, nginx -t, systemctl reload nginx)"

# ------------------------------------------------------------------- services
step "Enabling and starting services"
systemctl daemon-reload >>"$INSTALL_LOG" 2>&1 || die "systemctl daemon-reload failed."
systemctl enable netflow-panel.service netflow-collector.timer \
    netflow-disk-guard.timer netflow-nfcapd-watchdog.timer >>"$INSTALL_LOG" 2>&1 \
    || die "Failed to enable systemd units."
systemctl restart netflow-panel.service >>"$INSTALL_LOG" 2>&1 \
    || die "Failed to start netflow-panel.service. Check: journalctl -u netflow-panel -n 50"
systemctl start netflow-collector.timer netflow-disk-guard.timer \
    netflow-nfcapd-watchdog.timer >>"$INSTALL_LOG" 2>&1 \
    || die "Failed to start timers."
ok "Services enabled (panel + collector/disk-guard/watchdog timers)"

step "Running collector once (first aggregation)"
if systemctl start netflow-collector.service >>"$INSTALL_LOG" 2>&1; then
    ok "Collector run completed (repeats every 3 minutes via timer)"
else
    warn "First collector run failed - panel is up; check: journalctl -u netflow-collector -n 50"
fi

step "Health check http://127.0.0.1:${PORT}/api/health"
HEALTHY=0
for _ in $(seq 1 30); do
    if curl -fsS --max-time 3 "http://127.0.0.1:${PORT}/api/health" >>"$INSTALL_LOG" 2>&1; then
        HEALTHY=1; break
    fi
    sleep 2
done
if [ "$HEALTHY" -ne 1 ]; then
    fail "Panel did not answer /api/health on 127.0.0.1:${PORT} within 60s."
    fail "Check: systemctl status netflow-panel; journalctl -u netflow-panel -n 50"
    log_line "FAILED: health check"
    exit 1
fi
ok "Panel healthy on 127.0.0.1:${PORT}"

# -------------------------------------------------------------------- summary
printf '============================================================\n'
printf ' %s %s complete\n' "$APP_NAME" "$MODE"
printf ' URL:        http://%s/  (local: http://127.0.0.1:%s/)\n' "$DOMAIN" "$PORT"
printf ' Admin user: %s\n' "$ADMIN_USER"
if [ "$ADMIN_PASSWORD_SOURCE" = "generated" ]; then
    printf ' Admin pass: generated, stored in %s (mode 600)\n' "$CREDENTIALS_FILE"
elif [ "$ADMIN_PASSWORD_SOURCE" = "explicit" ]; then
    printf ' Admin pass: as provided (never printed; stored only in %s, mode 600)\n' "$ENV_FILE"
else
    printf ' Admin pass: unchanged from previous installation\n'
fi
printf ' Env/secrets: %s (mode 600) | Install log: %s\n' "$ENV_FILE" "$INSTALL_LOG"
printf ' Capture dir: %s (read-only for the panel, never deleted)\n' "$NFLOW_DIR"
printf ' Services:   systemctl status netflow-panel netflow-collector.timer\n'
printf '             systemctl status netflow-disk-guard.timer netflow-nfcapd-watchdog.timer\n'
printf ' Repair:     sudo ./install.sh --repair   Update: sudo ./install.sh --update\n'
if [ -n "$NGINX_BACKUP" ]; then
    printf ' Rollback:   cp %s %s && nginx -t && systemctl reload nginx\n' "$NGINX_BACKUP" "$NGINX_AVAILABLE"
fi
printf '============================================================\n'
log_line "=== ${APP_NAME} ${MODE} complete ==="
exit 0
