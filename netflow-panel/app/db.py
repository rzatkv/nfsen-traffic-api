"""NetFlow Panel database layer.

Production: MySQL (PyMySQL). Local verification only: SQLite via
NETFLOW_DB=sqlite:/path (never used by the installer).
Aggregates are compact: one row per interface per 3-minute bucket,
rolled into hourly (kept 90d) and daily (kept forever) tables.
"""
import hashlib, hmac, os, secrets, threading, time

DB_URL = os.environ.get("NETFLOW_DB", "mysql")
SCHEMA = [
"""CREATE TABLE IF NOT EXISTS users(
 id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(64) UNIQUE NOT NULL,
 password_hash VARCHAR(255) NOT NULL, role VARCHAR(16) NOT NULL DEFAULT 'viewer',
 active TINYINT NOT NULL DEFAULT 1, created_at BIGINT NOT NULL,
 last_login_at BIGINT NULL)""",
"""CREATE TABLE IF NOT EXISTS sessions(
 token_hash CHAR(64) PRIMARY KEY, user_id INT NOT NULL, expires_at BIGINT NOT NULL)""",
"""CREATE TABLE IF NOT EXISTS api_keys(
 id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(128) NOT NULL,
 key_hash CHAR(64) UNIQUE NOT NULL, prefix VARCHAR(16) NOT NULL,
 scopes VARCHAR(255) NOT NULL DEFAULT 'read', active TINYINT NOT NULL DEFAULT 1,
 created_at BIGINT NOT NULL, last_used_at BIGINT NULL,
 expires_at BIGINT NULL)""",
"""CREATE TABLE IF NOT EXISTS dashboards(
 id INT AUTO_INCREMENT PRIMARY KEY, user_id INT NOT NULL, name VARCHAR(128) NOT NULL,
 panels TEXT NOT NULL, updated_at BIGINT NOT NULL,
 device VARCHAR(128) NOT NULL DEFAULT '')""",
"""CREATE TABLE IF NOT EXISTS buckets(
 bucket_ts BIGINT NOT NULL, ifindex INT NOT NULL,
 in_bytes BIGINT NOT NULL DEFAULT 0, out_bytes BIGINT NOT NULL DEFAULT 0,
 in_packets BIGINT NOT NULL DEFAULT 0, out_packets BIGINT NOT NULL DEFAULT 0,
 flows BIGINT NOT NULL DEFAULT 0,
 PRIMARY KEY(bucket_ts, ifindex))""",
"""CREATE TABLE IF NOT EXISTS daily(
 day DATE NOT NULL, ifindex INT NOT NULL,
 in_bytes BIGINT NOT NULL DEFAULT 0, out_bytes BIGINT NOT NULL DEFAULT 0,
 in_packets BIGINT NOT NULL DEFAULT 0, out_packets BIGINT NOT NULL DEFAULT 0,
 flows BIGINT NOT NULL DEFAULT 0, PRIMARY KEY(day, ifindex))""",
"""CREATE TABLE IF NOT EXISTS hourly(
 hour_ts BIGINT NOT NULL, ifindex INT NOT NULL,
 in_bytes BIGINT NOT NULL DEFAULT 0, out_bytes BIGINT NOT NULL DEFAULT 0,
 in_packets BIGINT NOT NULL DEFAULT 0, out_packets BIGINT NOT NULL DEFAULT 0,
 flows BIGINT NOT NULL DEFAULT 0, PRIMARY KEY(hour_ts, ifindex))""",
"""CREATE TABLE IF NOT EXISTS rollup_verified(
 day DATE NOT NULL, ifindex INT NOT NULL,
 in_bytes BIGINT NOT NULL DEFAULT 0, out_bytes BIGINT NOT NULL DEFAULT 0,
 verified_at BIGINT NOT NULL, PRIMARY KEY(day, ifindex))""",
"""CREATE TABLE IF NOT EXISTS collected_files(
 filename VARCHAR(255) PRIMARY KEY, bucket_ts BIGINT NOT NULL, collected_at BIGINT NOT NULL)""",
"""CREATE TABLE IF NOT EXISTS interfaces_meta(
 ifindex INT PRIMARY KEY, router_name VARCHAR(128) NOT NULL,
 interface_name VARCHAR(255) NOT NULL, description VARCHAR(512) NOT NULL DEFAULT '',
 updated_at BIGINT NOT NULL, manual TINYINT NOT NULL DEFAULT 0)""",
"""CREATE TABLE IF NOT EXISTS devices(
 id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(128) UNIQUE NOT NULL,
 ip VARCHAR(64) NOT NULL DEFAULT '', flow_dir VARCHAR(512) NOT NULL DEFAULT '',
 udp_port INT NOT NULL DEFAULT 9996, description VARCHAR(512) NOT NULL DEFAULT '',
 active TINYINT NOT NULL DEFAULT 1, created_at BIGINT NOT NULL,
 updated_at BIGINT NOT NULL, manual TINYINT NOT NULL DEFAULT 0)""",
"""CREATE TABLE IF NOT EXISTS alerts(
 id INT AUTO_INCREMENT PRIMARY KEY, kind VARCHAR(32) NOT NULL, message VARCHAR(512) NOT NULL,
 started_at BIGINT NOT NULL, resolved_at BIGINT NULL)""",
"""CREATE TABLE IF NOT EXISTS saved_filters(
 id INT AUTO_INCREMENT PRIMARY KEY, user_id INT NOT NULL, name VARCHAR(128) NOT NULL,
 expression VARCHAR(1024) NOT NULL)""",
"""CREATE TABLE IF NOT EXISTS alert_rules(
 id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(128) NOT NULL, metric VARCHAR(64) NOT NULL,
 threshold BIGINT NOT NULL, cooldown_min INT NOT NULL DEFAULT 15, active TINYINT NOT NULL DEFAULT 1)""",
]

def _sqlite_schema(sql):
    return (sql.replace("INT AUTO_INCREMENT PRIMARY KEY", "INTEGER PRIMARY KEY AUTOINCREMENT")
               .replace("BIGINT", "INTEGER").replace("TINYINT", "INTEGER")
               .replace("DATE", "TEXT"))

class DB:
    def __init__(self):
        self.sqlite = DB_URL.startswith("sqlite:")
        self._lock = threading.RLock()
        self.ph = "?" if self.sqlite else "%s"
        self.conn = self._connect()
    def _connect(self):
        if self.sqlite:
            import sqlite3
            conn = sqlite3.connect(DB_URL[7:], check_same_thread=False)
            conn.row_factory = sqlite3.Row
            return conn
        import pymysql
        return pymysql.connect(
            host=os.environ.get("MYSQL_HOST", "127.0.0.1"),
            user=os.environ.get("MYSQL_USER", "netflow_panel"),
            password=os.environ.get("MYSQL_PASSWORD", ""),
            database=os.environ.get("MYSQL_DB", "netflow_panel"),
            autocommit=True, cursorclass=pymysql.cursors.DictCursor,
            connect_timeout=10, read_timeout=30, write_timeout=30)
    def _reconnect(self):
        try: self.conn.close()
        except Exception: pass
        self.conn = self._connect()
    def q(self, sql, args=()):
        if not self.sqlite:
            # PyMySQL treats % as a placeholder marker; escape literal
            # percent signs (e.g. DATE_FORMAT '%Y-%m-%d') before adding %s.
            sql = sql.replace("%", "%%")
        sql = sql.replace("?", self.ph)
        with self._lock:
            for attempt in (0, 1):
                try:
                    if not self.sqlite:
                        self.conn.ping(reconnect=True)
                    cur = self.conn.cursor()
                    cur.execute(sql, args)
                    return cur
                except Exception as e:
                    if self.sqlite or attempt == 1: raise
                    name = type(e).__name__
                    if name not in ("InterfaceError", "OperationalError"): raise
                    self._reconnect()
    def one(self, sql, args=()):
        with self._lock:
            r = self.q(sql, args).fetchone()
            return dict(r) if r else None
    def all(self, sql, args=()):
        with self._lock:
            return [dict(r) for r in self.q(sql, args).fetchall()]
    def _ensure_column(self, table, column, definition):
        """Additive migration for pre-existing tables: CREATE TABLE IF
        NOT EXISTS never adds columns to an old database, so check the
        live schema first and ALTER only when the column is missing.
        Real failures raise instead of being swallowed."""
        if self.sqlite:
            cols = [r["name"] for r in self.all(f"PRAGMA table_info({table})")]
        else:
            cols = [r["COLUMN_NAME"] for r in self.all(
                "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS "
                "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=?", (table,))]
        if column not in cols:
            self.q(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
            if self.sqlite: self.conn.commit()
    def init(self):
        for s in SCHEMA:
            self.q(_sqlite_schema(s) if self.sqlite else s)
        # Migration: manually edited interface metadata (manual=1) must
        # never be overwritten by the collector sync. Old databases
        # have the 5-column interfaces_meta; explicit-column INSERTs
        # in the collector work before and after this ALTER.
        self._ensure_column("interfaces_meta", "manual",
                            ("INTEGER" if self.sqlite else "TINYINT")
                            + " NOT NULL DEFAULT 0")
        self._ensure_column("dashboards", "device",
                            "VARCHAR(128) NOT NULL DEFAULT ''")
        # Additive migrations (2026-12-27 defect round): last sign-in,
        # API-key expiry, and a manual-edit flag on devices so the
        # seeded-IP backfill below never overwrites an operator edit.
        self._ensure_column("users", "last_login_at", "BIGINT NULL")
        self._ensure_column("api_keys", "expires_at", "BIGINT NULL")
        self._ensure_column("devices", "manual",
                            ("INTEGER" if self.sqlite else "TINYINT")
                            + " NOT NULL DEFAULT 0")
        # Seed the installed exporter as the first device so the panel
        # is configurable graphically right after install.
        # Exporter IP: explicit config wins; the installed Cisco 7606
        # exporter is known (172.16.1.233 -> collector :9996), so a
        # seeded device for it must never display a blank IP.
        router_name = os.environ.get("ROUTER_NAME", "Cisco7606")
        flow_dir = os.environ.get("NFLOW_DIR", "/data/nfsen-ng/live/Cisco7606")
        exporter_ip = (os.environ.get("EXPORTER_IP")
                       or os.environ.get("ROUTER_IP") or "")
        if not exporter_ip and ("7606" in router_name or "7606" in flow_dir):
            exporter_ip = "172.16.1.233"
        try:
            if not self.one("SELECT id FROM devices LIMIT 1"):
                self.q("""INSERT INTO devices(name,ip,flow_dir,udp_port,description,active,created_at,updated_at,manual)
                           VALUES (?,?,?,?,?,1,?,?,0)""",
                       (router_name, exporter_ip, flow_dir,
                        int(os.environ.get("NFLOW_UDP_PORT", "9996")),
                        "Flow exporter configured at install", now(), now()))
            elif exporter_ip:
                # Backfill only a seeded (never manually edited) device
                # whose IP is still empty; a manual IP always wins.
                self.q("""UPDATE devices SET ip=?, updated_at=?
                           WHERE (ip='' OR ip IS NULL) AND manual=0
                             AND (name=? OR flow_dir LIKE '%7606%')""",
                       (exporter_ip, now(), router_name))
            if self.sqlite: self.conn.commit()
        except Exception:
            pass
        # Sensible default alert rules, seeded once when none exist.
        # Fully editable/deletable in the panel afterwards.
        try:
            if not self.one("SELECT id FROM alert_rules LIMIT 1"):
                for name, metric, threshold, cooldown in [
                    ("Flow gap — no flows received", "gap_seconds", 600, 15),
                    ("Disk usage high", "disk_percent", 80, 60),
                    ("Interface down / silent", "interface_down", 1, 15),
                    ("Traffic spike — volume in window", "bytes", 100_000_000_000, 30),
                    ("Flow rate spike", "flows_per_sec", 50000, 30),
                ]:
                    self.q("INSERT INTO alert_rules(name,metric,threshold,cooldown_min,active) VALUES (?,?,?,?,1)",
                           (name, metric, threshold, cooldown))
        except Exception:
            pass
        if self.sqlite: self.conn.commit()

def hash_password(pw):
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000)
    return f"pbkdf2${salt}${dk.hex()}"
def check_password(pw, stored):
    try:
        _, salt, hexd = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000)
        return hmac.compare_digest(dk.hex(), hexd)
    except Exception:
        return False
def sha256(s): return hashlib.sha256(s.encode()).hexdigest()
def now(): return int(time.time())
