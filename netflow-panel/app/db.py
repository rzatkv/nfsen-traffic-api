"""NetFlow Panel database layer.

Production: MySQL (PyMySQL). Local verification only: SQLite via
NETFLOW_DB=sqlite:/path (never used by the installer).
Aggregates are compact: one row per interface per 3-minute bucket,
rolled into hourly (kept 90d) and daily (kept forever) tables.
"""
import hashlib, hmac, os, secrets, time

DB_URL = os.environ.get("NETFLOW_DB", "mysql")
SCHEMA = [
"""CREATE TABLE IF NOT EXISTS users(
 id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(64) UNIQUE NOT NULL,
 password_hash VARCHAR(255) NOT NULL, role VARCHAR(16) NOT NULL DEFAULT 'viewer',
 active TINYINT NOT NULL DEFAULT 1, created_at BIGINT NOT NULL)""",
"""CREATE TABLE IF NOT EXISTS sessions(
 token_hash CHAR(64) PRIMARY KEY, user_id INT NOT NULL, expires_at BIGINT NOT NULL)""",
"""CREATE TABLE IF NOT EXISTS api_keys(
 id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(128) NOT NULL,
 key_hash CHAR(64) UNIQUE NOT NULL, prefix VARCHAR(16) NOT NULL,
 scopes VARCHAR(255) NOT NULL DEFAULT 'read', active TINYINT NOT NULL DEFAULT 1,
 created_at BIGINT NOT NULL, last_used_at BIGINT NULL)""",
"""CREATE TABLE IF NOT EXISTS dashboards(
 id INT AUTO_INCREMENT PRIMARY KEY, user_id INT NOT NULL, name VARCHAR(128) NOT NULL,
 panels TEXT NOT NULL, updated_at BIGINT NOT NULL)""",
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
"""CREATE TABLE IF NOT EXISTS collected_files(
 filename VARCHAR(255) PRIMARY KEY, bucket_ts BIGINT NOT NULL, collected_at BIGINT NOT NULL)""",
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
        if self.sqlite:
            import sqlite3
            self.conn = sqlite3.connect(DB_URL[7:], check_same_thread=False)
            self.conn.row_factory = sqlite3.Row
            self.ph = "?"
        else:
            import pymysql
            self.conn = pymysql.connect(
                host=os.environ.get("MYSQL_HOST", "127.0.0.1"),
                user=os.environ.get("MYSQL_USER", "netflow_panel"),
                password=os.environ.get("MYSQL_PASSWORD", ""),
                database=os.environ.get("MYSQL_DB", "netflow_panel"),
                autocommit=True, cursorclass=pymysql.cursors.DictCursor)
            self.ph = "%s"
    def q(self, sql, args=()):
        sql = sql.replace("?", self.ph)
        cur = self.conn.cursor()
        cur.execute(sql, args)
        return cur
    def one(self, sql, args=()):
        r = self.q(sql, args).fetchone()
        return dict(r) if r else None
    def all(self, sql, args=()):
        return [dict(r) for r in self.q(sql, args).fetchall()]
    def init(self):
        for s in SCHEMA:
            self.q(_sqlite_schema(s) if self.sqlite else s)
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
