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
    if not lines: return {}
    header = [h.strip().lower() for h in lines[0].split(",")]
    def idx(*names):
        for n in names:
            if n in header: return header.index(n)
        return -1
    i_in, i_out = idx("inif", "input"), idx("outif", "output")
    i_bytes, i_pkts, i_flows = idx("bytes", "ibyt"), idx("packets", "ipkt"), idx("flows")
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
    dt = datetime.strptime(m.group(1), "%Y%m%d%H%M").replace(tzinfo=timezone.utc)
    return int(dt.timestamp())

def find_files(root=NFLOW_DIR):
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
        r = subprocess.run([NFDUMP, "-r", path, "-A", "inif,outif", "-o", "csv", "-q"],
                           capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            raise RuntimeError(f"nfdump failed for {name}: {r.stderr[:300]}")
        text = r.stdout
    else:
        text = runner(path)
    agg = parse_nfdump_csv(text)
    day = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")
    for ifindex, d in agg.items():
        db.q("""INSERT INTO buckets VALUES (?,?,?,?,?,?,?)
                ON DUPLICATE KEY UPDATE in_bytes=in_bytes+VALUES(in_bytes),
                out_bytes=out_bytes+VALUES(out_bytes),in_packets=in_packets+VALUES(in_packets),
                out_packets=out_packets+VALUES(out_packets),flows=flows+VALUES(flows)"""
             if not db.sqlite else
             """INSERT INTO buckets VALUES (?,?,?,?,?,?,?)
                ON CONFLICT(bucket_ts,ifindex) DO UPDATE SET
                in_bytes=in_bytes+excluded.in_bytes,out_bytes=out_bytes+excluded.out_bytes,
                in_packets=in_packets+excluded.in_packets,out_packets=out_packets+excluded.out_packets,
                flows=flows+excluded.flows""",
             (ts, ifindex, d["in_bytes"], d["out_bytes"], d["in_packets"], d["out_packets"], d["flows"]))
        db.q("""INSERT INTO daily VALUES (?,?,?,?,?,?,?)
                ON DUPLICATE KEY UPDATE in_bytes=in_bytes+VALUES(in_bytes),
                out_bytes=out_bytes+VALUES(out_bytes),in_packets=in_packets+VALUES(in_packets),
                out_packets=out_packets+VALUES(out_packets),flows=flows+VALUES(flows)"""
             if not db.sqlite else
             """INSERT INTO daily VALUES (?,?,?,?,?,?,?)
                ON CONFLICT(day,ifindex) DO UPDATE SET
                in_bytes=in_bytes+excluded.in_bytes,out_bytes=out_bytes+excluded.out_bytes,
                in_packets=in_packets+excluded.in_packets,out_packets=out_packets+excluded.out_packets,
                flows=flows+excluded.flows""",
             (day, ifindex, d["in_bytes"], d["out_bytes"], d["in_packets"], d["out_packets"], d["flows"]))
    db.q("INSERT INTO collected_files VALUES (?,?,?)", (name, ts, now()))
    if db.sqlite: db.conn.commit()
    return "done"

def health(db=None):
    files = find_files()
    newest = max((os.path.getmtime(f) for f in files), default=None)
    age = int(time.time() - newest) if newest else None
    try:
        du = shutil.disk_usage(NFLOW_DIR if os.path.isdir(NFLOW_DIR) else "/")
        disk_pct = round(du.used * 100 / du.total, 1)
    except OSError:
        disk_pct = None
    gap = age is None or age > 600
    return {"ok": not gap and (disk_pct or 0) < 90, "gap": gap,
            "newest_file_age_seconds": age, "disk_percent": disk_pct,
            "disk_warning": (disk_pct or 0) >= 80, "files": len(files)}

def prune(db):
    # 3-min buckets 14 days, daily forever -> DB stays tiny
    db.q("DELETE FROM buckets WHERE bucket_ts < ?", (now() - 14 * 86400,))
    if db.sqlite: db.conn.commit()

def main():
    db = DB(); db.init()
    done = 0
    for f in find_files():
        if collect_file(db, f) == "done": done += 1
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
