#!/usr/bin/env python3
"""
NfSen Traffic API
-----------------
Token-authenticated HTTP API that returns upload / download / total
traffic of one router interface for a date range, computed from the
raw nfcapd files that nfsen-ng's collector stores on disk.

Interface name -> ifIndex resolution reads the MySQL table
netflow_meta.interfaces directly (the same table the generator script
uses for nfsen-ng). If MySQL is unreachable it falls back to
/etc/nfsen-ng-interfaces.env so the API keeps answering.

Direction semantics (from the customer's point of view):
  upload   = flows whose *input* interface is the requested interface
             (traffic leaving the customer towards the router)
  download = flows whose *output* interface is the requested interface
             (traffic leaving the router towards the customer)

Only the Python standard library is used. No pip packages needed.

Configuration (environment variables):
  API_TOKEN        required, the bearer token clients must send
  API_BIND         default 127.0.0.1
  API_PORT         default 8088
  NFLOW_DIR        default /data/nfsen-ng/live/Cisco7606
  INTERFACES_ENV   default /etc/nfsen-ng-interfaces.env
  NFDUMP_BIN       default nfdump
  ROUTER_NAME      default Cisco7606
  MYSQL_BIN        default mysql
  MYSQL_HOST       default localhost
  MYSQL_USER       default nfsen_api
  MYSQL_PASSWORD   password of MYSQL_USER (read-only SELECT is enough)
  MYSQL_DB         default netflow_meta
"""

import csv
import hmac
import io
import json
import os
import re
import sqlite3
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
import sys
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

API_TOKEN = os.environ.get("API_TOKEN", "")
API_BIND = os.environ.get("API_BIND", "127.0.0.1")
API_PORT = int(os.environ.get("API_PORT", "8088"))
NFLOW_DIR = os.environ.get("NFLOW_DIR", "/data/nfsen-ng/live/Cisco7606")
INTERFACES_ENV = os.environ.get("INTERFACES_ENV", "/etc/nfsen-ng-interfaces.env")
NFDUMP_BIN = os.environ.get("NFDUMP_BIN", "nfdump")
ROUTER_NAME = os.environ.get("ROUTER_NAME", "Cisco7606")
MYSQL_BIN = os.environ.get("MYSQL_BIN", "mysql")
MYSQL_HOST = os.environ.get("MYSQL_HOST", "localhost")
MYSQL_USER = os.environ.get("MYSQL_USER", "nfsen_api")
MYSQL_PASSWORD = os.environ.get("MYSQL_PASSWORD", "")
MYSQL_DB = os.environ.get("MYSQL_DB", "netflow_meta")
CACHE_DB = os.environ.get(
    "CACHE_DB", "/var/lib/nfsen-traffic-api/cache.sqlite")


# ---------------------------------------------------------------- dates

def jalali_to_gregorian(jy, jm, jd):
    """Convert a Jalali date to Gregorian (arithmetic algorithm)."""
    jy += 1595
    days = -355668 + 365 * jy + (jy // 33) * 8 + ((jy % 33 + 3) // 4) + jd
    if jm < 7:
        days += (jm - 1) * 31
    else:
        days += (jm - 7) * 30 + 186
    gy = 400 * (days // 146097)
    days %= 146097
    if days > 36524:
        days -= 1
        gy += 100 * (days // 36524)
        days %= 36524
        if days >= 365:
            days += 1
    gy += 4 * (days // 1461)
    days %= 1461
    if days > 365:
        gy += (days - 1) // 365
        days = (days - 1) % 365
    gd = days + 1
    leap = (gy % 4 == 0 and gy % 100 != 0) or gy % 400 == 0
    month_days = [31, 29 if leap else 28, 31, 30, 31, 30,
                  31, 31, 30, 31, 30, 31]
    gm = 1
    while gm <= 12 and gd > month_days[gm - 1]:
        gd -= month_days[gm - 1]
        gm += 1
    return gy, gm, gd


def parse_datetime(value, end_of_day=False):
    """Parse ISO/Gregorian or Jalali (1405/09/27) date(-time) strings."""
    if value is None:
        raise ValueError("missing date")
    text = str(value).strip().replace("T", " ")
    m = re.match(
        r"^(\d{4})[-/](\d{1,2})[-/](\d{1,2})"
        r"(?:[ ](\d{1,2}):(\d{2})(?::(\d{2}))?)?$", text)
    if not m:
        raise ValueError("bad date format: %r" % value)
    year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    hour = int(m.group(4)) if m.group(4) else (23 if end_of_day else 0)
    minute = int(m.group(5)) if m.group(5) else (59 if end_of_day else 0)
    second = int(m.group(6)) if m.group(6) else (59 if end_of_day else 0)
    if year < 1700:  # Jalali year
        year, month, day = jalali_to_gregorian(year, month, day)
    return datetime(year, month, day, hour, minute, second)


# ------------------------------------------------------------ interfaces

def load_interfaces_mysql():
    """Read interfaces from MySQL netflow_meta.interfaces.

    Returns {ifname: (router, ifindex, label)} or None on any failure.
    Uses the mysql CLI so no Python MySQL driver is needed; the
    password travels via MYSQL_PWD, never on the command line.
    """
    query = ("SELECT router_name, ifindex, ifname, "
             "IFNULL(description, '') FROM interfaces ORDER BY ifindex")
    env = dict(os.environ)
    if MYSQL_PASSWORD:
        env["MYSQL_PWD"] = MYSQL_PASSWORD
    cmd = [MYSQL_BIN, "-h", MYSQL_HOST, "-u", MYSQL_USER,
           "-D", MYSQL_DB, "-N", "-B", "-e", query]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=15, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        sys.stderr.write("mysql lookup failed: %s\n"
                         % proc.stderr.strip()[:300])
        return None
    result = {}
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        router, ifindex, ifname, description = parts
        try:
            ifindex = int(ifindex)
        except ValueError:
            continue
        label = ifname
        if description:
            label = "%s (%s)" % (ifname, description.replace(":", "-"))
        result[ifname] = (router, ifindex, label)
        result.setdefault(str(ifindex), (router, ifindex, label))
    return result or None


def load_interfaces(path=INTERFACES_ENV):
    """Parse NFSEN_INTERFACES into {ifname: (router, ifindex, label)}."""
    result = {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            content = fh.read()
    except OSError:
        return result
    m = re.search(r"^NFSEN_INTERFACES=(.*)$", content, re.MULTILINE)
    if not m:
        return result
    for item in m.group(1).strip().strip('"').split(","):
        parts = item.strip().split(":", 2)
        if len(parts) != 3:
            continue
        router, ifindex, label = parts
        try:
            ifindex = int(ifindex)
        except ValueError:
            continue
        ifname = label.split(" (")[0].strip()
        result[ifname] = (router, ifindex, label)
        result.setdefault(str(ifindex), (router, ifindex, label))
    return result


def all_interfaces():
    """MySQL first (source of truth), env file as fallback."""
    return load_interfaces_mysql() or load_interfaces()


def resolve_interface(name):
    interfaces = all_interfaces()
    if name in interfaces:
        router, ifindex, label = interfaces[name]
        return router, ifindex, label
    # allow lookup by description label too
    for ifname, (router, ifindex, label) in interfaces.items():
        if label == name:
            return router, ifindex, label
    return None


# ---------------------------------------------------------------- nfdump

def nfcapd_stamp(dt):
    return dt.strftime("%Y%m%d%H%M")


def available_nfcapd_files(start, end):
    """Existing nfcapd files inside [start, end], sorted by bucket time.

    nfsen-ng may store buckets flat in NFLOW_DIR or in YYYY/MM/DD
    subdirectories, and nfdump -R fails hard when the first file of a
    range is missing, so collect the real paths and pass them with -r.
    """
    lo = nfcapd_stamp(start - timedelta(minutes=5))
    hi = nfcapd_stamp(end)
    found = []
    for root, _dirs, files in os.walk(NFLOW_DIR):
        for name in files:
            m = re.fullmatch(r"nfcapd\.(\d{12})", name)
            if m and lo <= m.group(1) <= hi:
                found.append((m.group(1), os.path.join(root, name)))
    found.sort()
    return [path for _stamp, path in found]


# ------------------------------------------------------- traffic engine
#
# Performance design: nfcapd buckets (5 minutes) are read one by one,
# aggregated inside nfdump itself (-A in,out), and the per-interface
# totals of every finished bucket are cached in SQLite. A repeated or
# overlapping request therefore only reads buckets that are new since
# the last request; polling every 5 minutes costs one bucket read.
# One pass serves any number of interfaces (batch), and a lock makes
# concurrent identical requests share the work instead of stampeding.

_cache_lock = threading.Lock()


def _cache_conn():
    os.makedirs(os.path.dirname(CACHE_DB), exist_ok=True)
    conn = sqlite3.connect(CACHE_DB, timeout=60)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS bucket_totals_v2 ("
        " bucket TEXT NOT NULL, size INTEGER NOT NULL,"
        " mtime INTEGER NOT NULL, ifindex INTEGER NOT NULL,"
        " upload_bytes INTEGER NOT NULL, download_bytes INTEGER NOT NULL,"
        " upload_packets INTEGER NOT NULL,"
        " download_packets INTEGER NOT NULL, flows INTEGER NOT NULL,"
        " PRIMARY KEY (bucket, ifindex))")
    return conn


def _filter_for(ifindexes):
    parts = []
    for ifindex in sorted(ifindexes):
        parts.append("in if %d or out if %d" % (ifindex, ifindex))
    return " or ".join(parts)


def _parse_multi(csv_text, ifindexes, start=None, end=None):
    """Sum upload/download per ifindex from nfdump CSV.

    Works for both raw flow rows and -A in,out aggregated rows.
    When start/end are given, partially overlapping flows are prorated.
    Returns {ifindex: [up, down, up_pkt, down_pkt, flows]}.
    """
    totals = {i: [0.0, 0.0, 0.0, 0.0, 0] for i in ifindexes}
    reader = csv.DictReader(io.StringIO(csv_text))
    if reader.fieldnames is None:
        return totals
    fields = {f.strip().lower(): f for f in reader.fieldnames if f}

    def col(row, *names):
        for name in names:
            if name in fields:
                value = row.get(fields[name])
                if value not in (None, ""):
                    return value
        return None

    for row in reader:
        try:
            in_if = int(float(col(row, "in", "input", "inif") or -1))
            out_if = int(float(col(row, "out", "output", "outif") or -1))
            nbytes = float(col(row, "ibyt", "bytes", "octets") or 0)
            npackets = float(col(row, "ipkt", "packets") or 0)
            nflows = float(col(row, "fl", "flows") or 1)
        except (TypeError, ValueError):
            continue
        if in_if not in totals and out_if not in totals:
            continue
        fraction = 1.0
        if start is not None and end is not None:
            ts_raw = col(row, "ts", "tstart", "start")
            te_raw = col(row, "te", "tend", "end")
            if ts_raw and te_raw:
                try:
                    ts = datetime.strptime(
                        ts_raw.strip(), "%Y-%m-%d %H:%M:%S.%f")
                    te = datetime.strptime(
                        te_raw.strip(), "%Y-%m-%d %H:%M:%S.%f")
                    total = (te - ts).total_seconds()
                    if total > 0:
                        overlap = (min(te, end)
                                   - max(ts, start)).total_seconds()
                        fraction = max(0.0, min(1.0, overlap / total))
                except ValueError:
                    fraction = 1.0
            if fraction <= 0:
                continue
        for ifindex, slot in ((in_if, 0), (out_if, 1)):
            if ifindex in totals:
                totals[ifindex][slot] += nbytes * fraction
                totals[ifindex][slot + 2] += npackets * fraction
                totals[ifindex][4] += nflows * fraction
    return totals


def _run_bucket(path, ifindexes, aggregated=True):
    cmd = [NFDUMP_BIN, "-r", path]
    if aggregated:
        cmd += ["-A", "in,out"]
    cmd += ["-o", "csv", _filter_for(ifindexes)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if proc.returncode != 0:
        if aggregated:  # very old nfdump: fall back to raw rows
            return _run_bucket(path, ifindexes, aggregated=False)
        raise RuntimeError(
            "nfdump failed: %s" % (proc.stderr.strip()[:500],))
    return proc.stdout


def traffic_batch(interfaces, start, end):
    """Totals for many interfaces in one cached, chunked pass."""
    resolved = []
    for interface in interfaces:
        item = resolve_interface(str(interface))
        if item is None:
            resolved.append((str(interface), None))
        else:
            resolved.append((str(interface), item))
    ifindexes = {item[1] for _name, item in resolved if item}
    totals = {i: [0.0, 0.0, 0.0, 0.0, 0] for i in ifindexes}
    if ifindexes:
        files = available_nfcapd_files(start, end)
        with _cache_lock:
            conn = _cache_conn()
            try:
                jobs = []   # (path, stat, missing ifindexes)
                edges = []
                for path in files:
                    stamp = os.path.basename(path).split(".", 1)[1]
                    bucket_start = datetime.strptime(stamp, "%Y%m%d%H%M")
                    bucket_end = bucket_start + timedelta(minutes=5)
                    full = (bucket_start >= start
                            and bucket_end <= end + timedelta(seconds=1))
                    stat = os.stat(path)
                    if not full:
                        edges.append(path)
                        continue
                    rows = conn.execute(
                        "SELECT ifindex, upload_bytes, download_bytes,"
                        " upload_packets, download_packets, flows"
                        " FROM bucket_totals_v2 WHERE bucket=? AND size=?"
                        " AND mtime=?",
                        (path, stat.st_size, int(stat.st_mtime))).fetchall()
                    cached = {r[0]: r[1:] for r in rows}
                    for ifindex in ifindexes & set(cached):
                        for slot in range(5):
                            totals[ifindex][slot] += cached[ifindex][slot]
                    missing = ifindexes - set(cached)
                    if missing:
                        jobs.append((path, stat, missing))
                if jobs:
                    workers = max(1, int(os.environ.get(
                        "CACHE_WORKERS", "4")))
                    def compute(job):
                        path, stat, missing = job
                        return job, _parse_multi(
                            _run_bucket(path, missing), missing)
                    with ThreadPoolExecutor(max_workers=workers) as pool:
                        for (path, stat, _missing), fresh in pool.map(
                                compute, jobs):
                            for ifindex, vals in fresh.items():
                                stored = tuple(int(round(v)) for v in vals)
                                conn.execute(
                                    "INSERT OR REPLACE INTO bucket_totals_v2"
                                    " VALUES (?,?,?,?,?,?,?,?,?)",
                                    (path, stat.st_size,
                                     int(stat.st_mtime), ifindex, *stored))
                                for slot in range(5):
                                    totals[ifindex][slot] += stored[slot]
                    conn.commit()
                for path in edges:
                    # Edge bucket: prorate flows, do not cache.
                    part = _parse_multi(
                        _run_bucket(path, ifindexes, aggregated=False),
                        ifindexes, start, end)
                    for ifindex in ifindexes:
                        for slot in range(5):
                            totals[ifindex][slot] += part[ifindex][slot]
            finally:
                conn.close()
    results = []
    for name, item in resolved:
        if item is None:
            results.append({"interface": name,
                            "error": "interface not found"})
            continue
        router, ifindex, label = item
        up, down, up_pkt, down_pkt, flows = totals[ifindex]
        results.append({
            "router": router,
            "interface": label.split(" (")[0].strip(),
            "label": label,
            "ifindex": ifindex,
            "from": start.strftime("%Y-%m-%d %H:%M:%S"),
            "to": end.strftime("%Y-%m-%d %H:%M:%S"),
            "upload_bytes": int(round(up)),
            "download_bytes": int(round(down)),
            "total_bytes": int(round(up + down)),
            "upload_packets": int(round(up_pkt)),
            "download_packets": int(round(down_pkt)),
            "flows": int(flows + 0.5),
        })
    return results


def traffic(interface, start, end):
    result = traffic_batch([interface], start, end)[0]
    if "error" in result:
        raise KeyError(interface)
    return result


# ------------------------------------------------------------------ http

class Handler(BaseHTTPRequestHandler):
    server_version = "NfSenTrafficAPI/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        if not API_TOKEN:
            return False
        header = self.headers.get("Authorization", "")
        token = ""
        if header.lower().startswith("bearer "):
            token = header[7:].strip()
        if not token:
            token = self.headers.get("X-API-Token", "").strip()
        return bool(token) and hmac.compare_digest(token, API_TOKEN)

    def handle_batch(self, params):
        if not self.authorized():
            return self.send_json(401, {"error": "unauthorized"})
        interfaces = params.get("interfaces") or params.get("interface")
        if isinstance(interfaces, str):
            interfaces = [x.strip() for x in interfaces.split(",")
                          if x.strip()]
        start_raw = params.get("from") or params.get("start") or params.get("date_from")
        end_raw = params.get("to") or params.get("end") or params.get("date_to")
        if not interfaces or not start_raw or not end_raw:
            return self.send_json(400, {
                "error": "interfaces, from and to are required"})
        try:
            start = parse_datetime(start_raw)
            end = parse_datetime(end_raw, end_of_day=True)
        except ValueError as exc:
            return self.send_json(400, {"error": str(exc)})
        if end < start:
            return self.send_json(400, {"error": "to is before from"})
        try:
            results = traffic_batch(list(interfaces), start, end)
        except Exception as exc:
            return self.send_json(500, {"error": str(exc)})
        return self.send_json(200, {
            "from": start.strftime("%Y-%m-%d %H:%M:%S"),
            "to": end.strftime("%Y-%m-%d %H:%M:%S"),
            "results": results})

    def handle_traffic(self, params):
        if not self.authorized():
            return self.send_json(401, {"error": "unauthorized"})
        interface = params.get("interface") or params.get("ifname")
        start_raw = params.get("from") or params.get("start") or params.get("date_from")
        end_raw = params.get("to") or params.get("end") or params.get("date_to")
        if not interface or not start_raw or not end_raw:
            return self.send_json(400, {
                "error": "interface, from and to are required"})
        try:
            start = parse_datetime(start_raw)
            end = parse_datetime(end_raw, end_of_day=True)
        except ValueError as exc:
            return self.send_json(400, {"error": str(exc)})
        if end < start:
            return self.send_json(400, {"error": "to is before from"})
        try:
            result = traffic(str(interface), start, end)
        except KeyError:
            return self.send_json(404, {"error": "interface not found",
                                        "interface": interface})
        except Exception as exc:  # nfdump / IO errors
            return self.send_json(500, {"error": str(exc)})
        return self.send_json(200, result)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            return self.send_json(200, {"ok": True})
        if parsed.path in ("/api/v1/traffic", "/traffic"):
            params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
            return self.handle_traffic(params)
        if parsed.path in ("/api/v1/traffic/batch", "/traffic/batch"):
            params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
            return self.handle_batch(params)
        if parsed.path in ("/api/v1/interfaces", "/interfaces"):
            if not self.authorized():
                return self.send_json(401, {"error": "unauthorized"})
            items = []
            seen = set()
            for ifname, (router, ifindex, label) in all_interfaces().items():
                if ifindex in seen:
                    continue
                seen.add(ifindex)
                items.append({"router": router, "ifindex": ifindex,
                              "interface": label.split(" (")[0].strip(),
                              "label": label})
            items.sort(key=lambda x: x["ifindex"])
            return self.send_json(200, {"interfaces": items})
        return self.send_json(404, {"error": "not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path not in ("/api/v1/traffic", "/traffic",
                               "/api/v1/traffic/batch", "/traffic/batch"):
            return self.send_json(404, {"error": "not found"})
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            params = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return self.send_json(400, {"error": "invalid JSON body"})
        if parsed.path.endswith("/batch"):
            return self.handle_batch(params)
        return self.handle_traffic(params)


def main():
    if not API_TOKEN:
        sys.stderr.write("API_TOKEN environment variable is required\n")
        return 1
    server = ThreadingHTTPServer((API_BIND, API_PORT), Handler)
    sys.stderr.write("listening on %s:%d\n" % (API_BIND, API_PORT))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
