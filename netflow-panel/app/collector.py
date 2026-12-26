"""Collector: every 3 minutes aggregate newest nfcapd files per interface.

Idempotent: collected_files(filename) primary key + bucket upsert by
(bucket_ts,ifindex) with REPLACE semantics per file contribution stored
once; re-running never double-counts because a file is processed only
if absent from collected_files, inside one transaction.
Exact integer bytes/packets/flows, no rounding.
"""
import os, re, shutil, subprocess, sys, time
from datetime import datetime, timezone
from .db import DB, now

NFLOW_DIR = os.environ.get("NFLOW_DIR", "/data/nfsen-ng/live/Cisco7606")
NFDUMP = os.environ.get("NFDUMP_BIN", "nfdump")
BUCKET = 180

def parse_nfdump_csv(text):
    """Parse `nfdump -A inif,outif -o csv` output -> {ifindex: dict}.
    Columns vary by version; locate by header names."""
    lines = [l for l in text.splitlines() if l.strip()]
    # nfdump -q suppresses the header (that was the empty-panel bug:
    # first data row was taken as header). Find the real header line.
    hi = next((i for i,l in enumerate(lines)
               if ("ibyt" in l.lower() or "bytes" in l.lower()) and ("in" in l.lower())), None)
    if hi is None: return {}
    header = [h.strip().lower() for h in lines[hi].split(",")]
    lines = lines[hi:]
    def idx(*names):
        for n in names:
            if n in header: return header.index(n)
        return -1
    i_in, i_out = idx("in", "inif", "input"), idx("out", "outif", "output")
    i_bytes, i_pkts, i_flows = idx("ibyt", "bytes", "octets"), idx("ipkt", "packets"), idx("fl", "flows")
    out = {}
    for line in lines[1:]:
        p = line.split(",")
        if len(p) < len(header) or i_bytes < 0: continue
        try:
            b, pk = int(float(p[i_bytes])), int(float(p[i_pkts])) if i_pkts >= 0 else 0
            fl = int(float(p[i_flows])) if i_flows >= 0 else 1
            ii = int(float(p[i_in])) if i_in >= 0 else 0
            oi = int(float(p[i_out])) if i_out >= 0 else 0
        except ValueError:
            continue
        if ii:
            d = out.setdefault(ii, dict(in_bytes=0, out_bytes=0, in_packets=0, out_packets=0, flows=0))
            d["in_bytes"] += b; d["in_packets"] += pk; d["flows"] += fl
        if oi:
            d = out.setdefault(oi, dict(in_bytes=0, out_bytes=0, in_packets=0, out_packets=0, flows=0))
            d["out_bytes"] += b; d["out_packets"] += pk
            if not ii: d["flows"] += fl
    return out

def file_bucket_ts(name):
    m = re.search(r"nfcapd\.(\d{12})", name)
    if not m: return None
    # nfcapd filenames are LOCAL time; treating them as UTC put buckets
    # hours in the future (empty charts in Tehran, UTC+3:30).
    dt = datetime.strptime(m.group(1), "%Y%m%d%H%M").astimezone()
    return int(dt.timestamp())

def find_files(root=None):
    root = root or NFLOW_DIR
    found = []
    for dirpath, _, files in os.walk(root):
        for f in files:
            if re.fullmatch(r"nfcapd\.\d{12}", f):
                found.append(os.path.join(dirpath, f))
    return sorted(found)

def collect_file(db, path, runner=None):
    name = os.path.basename(path)
    if db.one("SELECT filename FROM collected_files WHERE filename=?", (name,)):
        return "skip"
    ts = file_bucket_ts(name)
    if runner is None:
        # Aggregation tags are inif/outif (in/out are only CSV column
        # names; "-A in,out" fails: Unknown aggregation field 'in').
        r = subprocess.run([NFDUMP, "-r", path, "-A", "inif,outif", "-o", "csv"],
                           capture_output=True, text=True, timeout=600)
        if r.returncode != 0:  # very old nfdump: fall back to raw rows
            r = subprocess.run([NFDUMP, "-r", path, "-o", "csv"],
                               capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            raise RuntimeError(f"nfdump failed for {name}: {r.stderr[:300]}")
        text = r.stdout
    else:
        text = runner(path)
    agg = parse_nfdump_csv(text)
    day = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")
    # Atomic per file: buckets/daily use +=, so a crash or timeout
    # mid-file followed by a retry used to double-count the partial
    # rows (inflated totals on every interface). One transaction:
    # either the whole file + its collected marker land, or nothing.
    if not db.sqlite:
        db.q("START TRANSACTION")
    try:
        _collect_agg(db, ts, day, agg)
        db.q("INSERT INTO collected_files(filename,bucket_ts,collected_at) VALUES (?,?,?)", (name, ts, now()))
        if db.sqlite: db.conn.commit()
        else: db.q("COMMIT")
    except Exception:
        try:
            if db.sqlite: db.conn.rollback()
            else: db.q("ROLLBACK")
        except Exception:
            pass
        raise
    return "done"

def _collect_agg(db, ts, day, agg):
    for ifindex, d in agg.items():
        db.q("""INSERT INTO buckets(bucket_ts,ifindex,in_bytes,out_bytes,in_packets,out_packets,flows) VALUES (?,?,?,?,?,?,?)
                ON DUPLICATE KEY UPDATE in_bytes=in_bytes+VALUES(in_bytes),
                out_bytes=out_bytes+VALUES(out_bytes),in_packets=in_packets+VALUES(in_packets),
                out_packets=out_packets+VALUES(out_packets),flows=flows+VALUES(flows)"""
             if not db.sqlite else
             """INSERT INTO buckets(bucket_ts,ifindex,in_bytes,out_bytes,in_packets,out_packets,flows) VALUES (?,?,?,?,?,?,?)
                ON CONFLICT(bucket_ts,ifindex) DO UPDATE SET
                in_bytes=in_bytes+excluded.in_bytes,out_bytes=out_bytes+excluded.out_bytes,
                in_packets=in_packets+excluded.in_packets,out_packets=out_packets+excluded.out_packets,
                flows=flows+excluded.flows""",
             (ts, ifindex, d["in_bytes"], d["out_bytes"], d["in_packets"], d["out_packets"], d["flows"]))
        db.q("""INSERT INTO daily(day,ifindex,in_bytes,out_bytes,in_packets,out_packets,flows) VALUES (?,?,?,?,?,?,?)
                ON DUPLICATE KEY UPDATE in_bytes=in_bytes+VALUES(in_bytes),
                out_bytes=out_bytes+VALUES(out_bytes),in_packets=in_packets+VALUES(in_packets),
                out_packets=out_packets+VALUES(out_packets),flows=flows+VALUES(flows)"""
             if not db.sqlite else
             """INSERT INTO daily(day,ifindex,in_bytes,out_bytes,in_packets,out_packets,flows) VALUES (?,?,?,?,?,?,?)
                ON CONFLICT(day,ifindex) DO UPDATE SET
                in_bytes=in_bytes+excluded.in_bytes,out_bytes=out_bytes+excluded.out_bytes,
                in_packets=in_packets+excluded.in_packets,out_packets=out_packets+excluded.out_packets,
                flows=flows+excluded.flows""",
             (day, ifindex, d["in_bytes"], d["out_bytes"], d["in_packets"], d["out_packets"], d["flows"]))

def _nfcapd_proc():
    """(pid, uptime_seconds) of the running nfcapd, from /proc."""
    try:
        boot = next(int(l.split()[1]) for l in open("/proc/stat")
                    if l.startswith("btime "))
        hz = os.sysconf("SC_CLK_TCK")
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                if open(f"/proc/{pid}/comm").read().strip() != "nfcapd":
                    continue
                stat = open(f"/proc/{pid}/stat").read()
                start_ticks = int(stat.rsplit(") ", 1)[1].split()[19])
                return int(pid), max(0, int(time.time() - boot - start_ticks / hz))
            except (OSError, ValueError, IndexError):
                continue
    except (OSError, StopIteration, ValueError):
        pass
    return None, None

def _udp_drops(port=9996):
    """Kernel UDP receive drops for the nfcapd socket (/proc/net/udp)."""
    try:
        for line in open("/proc/net/udp").readlines()[1:]:
            p = line.split()
            if int(p[1].split(":")[1], 16) == port:
                return int(p[-1])
    except (OSError, ValueError, IndexError):
        pass
    return None

def health(db=None):
    files = find_files()
    # The file nfcapd is writing right now is the true "last flow";
    # completed nfcapd.YYYYMMDDHHMM files lag by one rotation.
    current = []
    for dirpath, _, names in os.walk(NFLOW_DIR):
        current += [os.path.join(dirpath, n) for n in names
                    if n.startswith("nfcapd.current")]
    newest = max((os.path.getmtime(f) for f in files + current), default=None)
    age = int(time.time() - newest) if newest else None
    try:
        du = shutil.disk_usage(NFLOW_DIR if os.path.isdir(NFLOW_DIR) else "/")
        disk_pct = round(du.used * 100 / du.total, 1)
    except OSError:
        disk_pct = None
    gap = age is None or age > 600
    pid, uptime = _nfcapd_proc()
    running = pid is not None or not gap
    h = {"ok": not gap and (disk_pct or 0) < 90, "gap": gap,
         "status": "running" if running else "down",
         "collector": "running" if running else "down",
         "nfcapd_pid": pid, "uptime_seconds": uptime,
         "last_flow_at": int(newest) if newest else None,
         "gap_seconds": age, "dropped_flows": _udp_drops(),
         "newest_file_age_seconds": age, "disk_percent": disk_pct,
         "disk_warning": (disk_pct or 0) >= 80, "files": len(files)}
    try:
        h["version"] = open(os.path.join(os.path.dirname(__file__),
                                         "..", "VERSION")).read().strip()
    except OSError:
        pass
    if db is not None:
        try:
            last = db.one("SELECT MAX(bucket_ts) m FROM buckets")
            if last and last["m"]:
                r = db.one("""SELECT SUM(flows) fl, SUM(in_packets) pk
                              FROM buckets WHERE bucket_ts=?""", (last["m"],))
                # flows/packets are counted once per flow (input side).
                h["flows_per_sec"] = round(int(r["fl"] or 0) / BUCKET, 1)
                h["packets_per_sec"] = round(int(r["pk"] or 0) / BUCKET, 1)
                h["last_bucket_ts"] = int(last["m"])
            h["interfaces"] = db.one(
                "SELECT COUNT(DISTINCT ifindex) c FROM daily")["c"]
            h["database"] = "ok (" + ("SQLite" if db.sqlite else "MySQL") + ")"
            h["storage_bytes"] = db_size_report(db)["traffic_tables_bytes"]
        except Exception:
            h["database"] = "error"
    return h

RAW_RETENTION_DAYS = 14      # 3-minute buckets
HOURLY_RETENTION_DAYS = 400  # hourly aggregates (~13 months)
# daily: forever. Monthly/yearly derived from daily.
# Consumption totals are NEVER deleted; only granularity compacts,
# and only after the coarser total is verified byte-exact.

def rollup(db):
    """Recompute hourly from buckets (idempotent replace per hour) and
    verify each complete day: daily total must equal bucket sum exactly.
    A mismatched daily row is repaired FROM the buckets (source of
    truth) only while that day's buckets are still fully present."""
    cutoff_hour = (now() // 3600) * 3600  # current hour still collecting
    rows = db.all("""SELECT (bucket_ts/3600)*3600 hour_ts, ifindex,
        SUM(in_bytes) in_bytes, SUM(out_bytes) out_bytes,
        SUM(in_packets) in_packets, SUM(out_packets) out_packets,
        SUM(flows) flows FROM buckets WHERE bucket_ts < ?
        GROUP BY hour_ts, ifindex""" if db.sqlite else
        """SELECT FLOOR(bucket_ts/3600)*3600 hour_ts, ifindex,
        SUM(in_bytes) in_bytes, SUM(out_bytes) out_bytes,
        SUM(in_packets) in_packets, SUM(out_packets) out_packets,
        SUM(flows) flows FROM buckets WHERE bucket_ts < ?
        GROUP BY hour_ts, ifindex""", (cutoff_hour,))
    for r in rows:
        db.q("REPLACE INTO hourly(hour_ts,ifindex,in_bytes,out_bytes,in_packets,out_packets,flows) VALUES (?,?,?,?,?,?,?)",
             (int(r["hour_ts"]), r["ifindex"], r["in_bytes"], r["out_bytes"],
              r["in_packets"], r["out_packets"], r["flows"]))
    today = datetime.fromtimestamp(now(), timezone.utc).strftime("%Y-%m-%d")
    day_rows = db.all("""SELECT date(bucket_ts,'unixepoch') day, ifindex,
        SUM(in_bytes) in_bytes, SUM(out_bytes) out_bytes FROM buckets
        GROUP BY day, ifindex""" if db.sqlite else
        """SELECT DATE(FROM_UNIXTIME(bucket_ts)) day, ifindex,
        SUM(in_bytes) in_bytes, SUM(out_bytes) out_bytes FROM buckets
        GROUP BY day, ifindex""")
    verified = 0
    for r in day_rows:
        day = str(r["day"])
        if day >= today:
            continue  # incomplete day
        daily = db.one("SELECT in_bytes,out_bytes FROM daily WHERE day=? AND ifindex=?",
                       (day, r["ifindex"]))
        if daily is None or (daily["in_bytes"], daily["out_bytes"]) != (r["in_bytes"], r["out_bytes"]):
            # Repair from buckets; never shrink a verified total.
            prev = db.one("SELECT in_bytes,out_bytes FROM rollup_verified WHERE day=? AND ifindex=?",
                          (day, r["ifindex"]))
            if prev and (prev["in_bytes"] + prev["out_bytes"]) > (r["in_bytes"] + r["out_bytes"]):
                continue  # buckets partially pruned; verified total wins
            db.q("REPLACE INTO daily(day,ifindex,in_bytes,out_bytes,in_packets,out_packets,flows) VALUES (?,?,?,?,?,?,?)",
                 (day, r["ifindex"], r["in_bytes"], r["out_bytes"], 0, 0, 0)) \
                if daily is None else None
            if daily is not None:
                db.q("UPDATE daily SET in_bytes=?,out_bytes=? WHERE day=? AND ifindex=?",
                     (r["in_bytes"], r["out_bytes"], day, r["ifindex"]))
        db.q("REPLACE INTO rollup_verified(day,ifindex,in_bytes,out_bytes,verified_at) VALUES (?,?,?,?,?)",
             (day, r["ifindex"], r["in_bytes"], r["out_bytes"], now()))
        verified += 1
    if db.sqlite: db.conn.commit()
    return {"hourly_rows": len(rows), "verified_days": verified}

def prune(db):
    """Prune only verified data: buckets >14d whose day is verified in
    daily; hourly >400d whose day is verified. Daily never pruned."""
    rollup(db)
    cutoff = now() - RAW_RETENTION_DAYS * 86400
    verified_days = {str(r["day"]) for r in db.all(
        "SELECT DISTINCT day FROM rollup_verified")}
    pruned = 0
    old = db.all("SELECT DISTINCT bucket_ts FROM buckets WHERE bucket_ts < ?",
                 (cutoff,))
    for r in old:
        day = datetime.fromtimestamp(r["bucket_ts"], timezone.utc).strftime("%Y-%m-%d")
        if day in verified_days:
            cur = db.q("DELETE FROM buckets WHERE bucket_ts=?", (r["bucket_ts"],))
            pruned += cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
    hourly_cutoff = now() - HOURLY_RETENTION_DAYS * 86400
    old_h = db.all("SELECT DISTINCT hour_ts FROM hourly WHERE hour_ts < ?",
                   (hourly_cutoff,))
    for r in old_h:
        day = datetime.fromtimestamp(r["hour_ts"], timezone.utc).strftime("%Y-%m-%d")
        if day in verified_days:
            db.q("DELETE FROM hourly WHERE hour_ts=?", (r["hour_ts"],))
    # collected_files: raw nfcapd files are disk-guarded away after ~3d,
    # so markers older than 30d can never be re-collected.
    db.q("DELETE FROM collected_files WHERE collected_at < ?",
         (now() - 30 * 86400,))
    if db.sqlite: db.conn.commit()
    return {"buckets_pruned": pruned}

def db_size_report(db):
    tables = {}
    total = 0
    for name in ("buckets", "hourly", "daily", "collected_files",
                 "rollup_verified"):
        rows = db.one(f"SELECT COUNT(*) c FROM {name}")["c"]
        size = 0
        if not db.sqlite:
            r = db.one("""SELECT data_length+index_length s
                FROM information_schema.tables
                WHERE table_schema=DATABASE() AND table_name=?""", (name,))
            size = int(r["s"] or 0) if r else 0
        tables[name] = {"rows": rows, "bytes": size}
        total += size
    oldest = db.one("SELECT MIN(day) d FROM daily")
    return {"retention": {"raw_bucket_days": RAW_RETENTION_DAYS,
                          "hourly_days": HOURLY_RETENTION_DAYS,
                          "daily": "forever"},
            "tables": tables, "traffic_tables_bytes": total,
            "oldest_daily": str(oldest["d"]) if oldest and oldest["d"] else None,
            "verified_days": db.one(
                "SELECT COUNT(*) c FROM rollup_verified")["c"]}


RECOLLECT_BEFORE = 1798282800  # 2026-12-26 fix: files marked collected with empty agg

def interfaces_env_names():
    """Names from /etc/nfsen-ng-interfaces.env (nfsen-traffic-api fallback)."""
    out={}
    env={}
    try:
        for line in open(os.environ.get("INTERFACES_ENV","/etc/nfsen-ng-interfaces.env")):
            line=line.strip()
            if line and not line.startswith("#") and "=" in line:
                k,v=line.split("=",1); env[k.strip()]=v.strip().strip('"').strip("'")
    except OSError:
        pass
    raw=env.get("NFSEN_INTERFACES","")
    for part in re.split(r"[;\n]", raw):
        bits=[b.strip() for b in part.split(":")]
        # router:ifindex:ifname:description (description may contain ':')
        if len(bits)>=3 and bits[1].isdigit():
            out[int(bits[1])]={"router_name":bits[0] or "Cisco7606",
                "ifindex":int(bits[1]),"interface_name":bits[2],
                "description":":".join(bits[3:])}
    return out


def sync_interfaces(db):
    n = 0
    try:
        import pymysql
        c = pymysql.connect(host=os.environ.get("META_MYSQL_HOST", os.environ.get("MYSQL_HOST", "127.0.0.1")),
            user=os.environ.get("META_MYSQL_USER", os.environ.get("MYSQL_USER", "netflow_panel")),
            password=os.environ.get("META_MYSQL_PASSWORD", os.environ.get("MYSQL_PASSWORD", "")),
            database="netflow_meta", cursorclass=pymysql.cursors.DictCursor, connect_timeout=5)
        with c.cursor() as cur:
            cur.execute("SELECT router_name,ifindex,ifname,description FROM interfaces")
            rows = cur.fetchall()
        c.close()
        for r in rows:
            db.q("""INSERT INTO interfaces_meta(ifindex,router_name,interface_name,description,updated_at) VALUES (?,?,?,?,?)
                    ON DUPLICATE KEY UPDATE
                    router_name=IF(manual=1,router_name,VALUES(router_name)),
                    interface_name=IF(manual=1,interface_name,VALUES(interface_name)),
                    description=IF(manual=1,description,VALUES(description)),
                    updated_at=IF(manual=1,updated_at,VALUES(updated_at))""" if not db.sqlite else
                 """INSERT INTO interfaces_meta(ifindex,router_name,interface_name,description,updated_at) VALUES (?,?,?,?,?)
                    ON CONFLICT(ifindex) DO UPDATE SET router_name=excluded.router_name,
                    interface_name=excluded.interface_name,description=excluded.description,
                    updated_at=excluded.updated_at WHERE interfaces_meta.manual=0""",
                 (int(r["ifindex"]), r["router_name"] or "Cisco7606", r["ifname"],
                  r["description"] or "", now()))
            n += 1
    except Exception:
        pass
    try:
        for idx, d in interfaces_env_names().items():
            db.q("""INSERT INTO interfaces_meta(ifindex,router_name,interface_name,description,updated_at) VALUES (?,?,?,?,?)
                    ON DUPLICATE KEY UPDATE
                    interface_name=IF(manual=1,interface_name,VALUES(interface_name)),
                    description=IF(manual=1,description,VALUES(description)),
                    updated_at=IF(manual=1,updated_at,VALUES(updated_at))"""
                 if not db.sqlite else
                 """INSERT INTO interfaces_meta(ifindex,router_name,interface_name,description,updated_at) VALUES (?,?,?,?,?)
                    ON CONFLICT(ifindex) DO UPDATE SET
                    interface_name=excluded.interface_name,
                    description=excluded.description,updated_at=excluded.updated_at
                    WHERE interfaces_meta.manual=0""",
                 (idx, d["router_name"], d["interface_name"], d["description"], now()))
            n += 1
    except Exception:
        pass
    for r in db.all("SELECT DISTINCT ifindex FROM buckets UNION SELECT DISTINCT ifindex FROM daily"):
        db.q("INSERT IGNORE INTO interfaces_meta(ifindex,router_name,interface_name,description,updated_at) VALUES (?,?,?,?,?)" if not db.sqlite else
             "INSERT OR IGNORE INTO interfaces_meta(ifindex,router_name,interface_name,description,updated_at) VALUES (?,?,?,?,?)",
             (int(r["ifindex"]), "Cisco7606", f"if{r['ifindex']}", "", now()))
    if db.sqlite: db.conn.commit()
    return n

def repair_future_buckets(db):
    off = int(datetime.now().astimezone().utcoffset().total_seconds())
    if not off: return 0
    rows = db.all("SELECT * FROM buckets WHERE bucket_ts > ?", (now()+600,))
    for r in rows:
        db.q("DELETE FROM buckets WHERE bucket_ts=? AND ifindex=?", (r["bucket_ts"], r["ifindex"]))
        db.q("""INSERT INTO buckets(bucket_ts,ifindex,in_bytes,out_bytes,in_packets,out_packets,flows) VALUES (?,?,?,?,?,?,?)
                ON DUPLICATE KEY UPDATE in_bytes=in_bytes+VALUES(in_bytes),
                out_bytes=out_bytes+VALUES(out_bytes),in_packets=in_packets+VALUES(in_packets),
                out_packets=out_packets+VALUES(out_packets),flows=flows+VALUES(flows)"""
             if not db.sqlite else
             """INSERT INTO buckets(bucket_ts,ifindex,in_bytes,out_bytes,in_packets,out_packets,flows) VALUES (?,?,?,?,?,?,?)
                ON CONFLICT(bucket_ts,ifindex) DO UPDATE SET
                in_bytes=in_bytes+excluded.in_bytes,out_bytes=out_bytes+excluded.out_bytes,
                in_packets=in_packets+excluded.in_packets,out_packets=out_packets+excluded.out_packets,
                flows=flows+excluded.flows""",
             (r["bucket_ts"]-off, r["ifindex"], r["in_bytes"], r["out_bytes"],
              r["in_packets"], r["out_packets"], r["flows"]))
    db.q("UPDATE collected_files SET bucket_ts=bucket_ts-? WHERE bucket_ts > ?", (off, now()+600))
    if db.sqlite: db.conn.commit()
    return len(rows)

NFSEN_NG_SQLITE = os.environ.get("NFSEN_NG_SQLITE",
    "/var/www/html/nfsen-ng/backend/settings/nfsen-ng.sqlite")

def import_nfsen_ng(db, path=None):
    """Import nfsen-ng existing DB/history: settings SQLite (sources,
    alerts, filters) + interface metadata. Traffic history itself is
    the nfcapd files, backfilled by collect over all files. Idempotent,
    source read-only, never deleted."""
    path = path or NFSEN_NG_SQLITE
    if not os.path.isfile(path): return {"imported": 0, "note": "no nfsen-ng sqlite"}
    import sqlite3
    n = 0
    try:
        src = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        src.row_factory = sqlite3.Row
        tables = [r[0] for r in src.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
        for t in tables:
            cols = [r[1].lower() for r in src.execute(f"PRAGMA table_info({t})")]
            rows = src.execute(f"SELECT * FROM {t} LIMIT 5000").fetchall()
            for r in rows:
                d = {k.lower(): r[k] for k in r.keys()}
                name = d.get("name") or d.get("title") or ""
                if "alert" in t and name:
                    if not db.one("SELECT id FROM alert_rules WHERE name=?", (str(name),)):
                        db.q("INSERT INTO alert_rules(name,metric,threshold,cooldown_min,active) VALUES (?,?,?,?,1)",
                             (str(name), str(d.get("metric") or "bytes"),
                              int(float(d.get("threshold") or 0)), 15)); n += 1
                elif ("filter" in t or "profile" in t) and name:
                    expr = d.get("expression") or d.get("filter") or d.get("query") or ""
                    if expr and not db.one("SELECT id FROM saved_filters WHERE name=?", (str(name),)):
                        db.q("INSERT INTO saved_filters(user_id,name,expression) VALUES (1,?,?)",
                             (str(name), str(expr))); n += 1
        src.close()
    except Exception as e:
        return {"imported": n, "note": str(e)}
    sync_interfaces(db)
    if db.sqlite: db.conn.commit()
    return {"imported": n, "tables": tables}

def main():
    db = DB(); db.init()
    # Repair: files marked collected while parser returned empty, and
    # future-dated buckets from the old UTC filename bug.
    db.q("""DELETE FROM collected_files
            WHERE bucket_ts NOT IN (SELECT DISTINCT bucket_ts FROM buckets)""")
    repair_future_buckets(db)
    import_nfsen_ng(db)
    files = find_files()
    # One-time repair (2026-12-26): aggregates collected before the
    # atomic-collect fix may be inflated by partial-file retries.
    # Rebuild buckets/daily/hourly for the window still on disk from
    # the raw nfcapd files; older daily history is left untouched.
    marker = db.one("SELECT filename FROM collected_files WHERE filename='__rebuild_20261226__'")
    if files and not marker:
        stamps = [file_bucket_ts(os.path.basename(f)) for f in files]
        stamps = [t for t in stamps if t]
        if stamps:
            lo = min(stamps)
            lo_day = datetime.fromtimestamp(lo, timezone.utc).strftime("%Y-%m-%d")
            db.q("DELETE FROM buckets WHERE bucket_ts >= ?", (lo,))
            db.q("DELETE FROM hourly WHERE hour_ts >= ?", (lo - lo % 3600,))
            db.q("DELETE FROM daily WHERE day >= ?", (lo_day,))
            db.q("DELETE FROM collected_files WHERE bucket_ts >= ?", (lo,))
            db.q("INSERT INTO collected_files(filename,bucket_ts,collected_at) VALUES ('__rebuild_20261226__', ?, ?)",
                 (lo, now()))
            if db.sqlite: db.conn.commit()
    done = 0
    for f in files:
        if collect_file(db, f) == "done": done += 1
    sync_interfaces(db)
    prune(db)
    h = health(db)
    if h["gap"]:
        if not db.one("SELECT id FROM alerts WHERE kind='gap' AND resolved_at IS NULL"):
            db.q("INSERT INTO alerts(kind,message,started_at) VALUES ('gap',?,?)",
                 (f"No new nfcapd file for {h['newest_file_age_seconds']}s", now()))
    else:
        db.q("UPDATE alerts SET resolved_at=? WHERE kind='gap' AND resolved_at IS NULL", (now(),))
    if db.sqlite: db.conn.commit()
    print(f"collected={done} gap={h['gap']} disk={h['disk_percent']}%")
    return 0

if __name__ == "__main__":
    sys.exit(main())
