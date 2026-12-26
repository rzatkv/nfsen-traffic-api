import os, sys, tempfile, unittest
os.environ["NETFLOW_DB"] = "sqlite:" + tempfile.mktemp(suffix=".db")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.db import DB, hash_password, check_password
from app.collector import parse_nfdump_csv, collect_file, health

CSV = "inif,outif,bytes,packets,flows\n58,84,1000,10,2\n84,58,500,5,1\n"
class T(unittest.TestCase):
    def test_parse(self):
        a = parse_nfdump_csv(CSV)
        self.assertEqual(a[84]["out_bytes"], 1000)
        self.assertEqual(a[84]["in_bytes"], 500)
        self.assertEqual(a[58]["in_bytes"], 1000)
    def test_idempotent(self):
        db = DB(); db.init()
        p = "/tmp/nfcapd.202612261200"
        open(p, "w").write("x")
        self.assertEqual(collect_file(db, p, runner=lambda _: CSV), "done")
        self.assertEqual(collect_file(db, p, runner=lambda _: CSV), "skip")
        row = db.one("SELECT SUM(in_bytes+out_bytes) t FROM daily")
        self.assertEqual(row["t"], 3000)
    def test_password(self):
        self.assertTrue(check_password("secret", hash_password("secret")))
        self.assertFalse(check_password("wrong", hash_password("secret")))
    def test_gap(self):
        os.environ["NFLOW_DIR"] = "/nonexistent"
        import app.collector as c; c.NFLOW_DIR = "/nonexistent"
        self.assertTrue(health()["gap"])
if __name__ == "__main__": unittest.main()

REAL_CSV = """ts,te,td,sa,da,sp,dp,pr,flg,fwd,stos,ipkt,ibyt,opkt,obyt,in,out,srcas,dstas
2026-12-26 12:00:00.000,2026-12-26 12:03:00.000,180.000,10.0.0.1,10.0.0.2,1234,80,6,0,0,0,10,1000,0,0,58,84,0,0
Summary: total flows: 1, total bytes: 1000, total packets: 10, avg bps: 44, avg pps: 0, avg Bpp: 100
"""
class T2(unittest.TestCase):
    def test_real_nfdump_header(self):
        a=parse_nfdump_csv(REAL_CSV)
        self.assertEqual(a[58]["in_bytes"],1000)
        self.assertEqual(a[84]["out_bytes"],1000)
    def test_import_nfsen_ng(self):
        import sqlite3
        from app.collector import import_nfsen_ng
        src="/tmp/nfsen-ng-test.sqlite"
        try: os.remove(src)
        except OSError: pass
        c=sqlite3.connect(src)
        c.execute("CREATE TABLE alert_rules(id INTEGER,name TEXT,threshold INTEGER)")
        c.execute("INSERT INTO alert_rules VALUES(1,'old-rule',5000)")
        c.execute("CREATE TABLE saved_filters(id INTEGER,name TEXT,expression TEXT)")
        c.execute("INSERT INTO saved_filters VALUES(1,'old-filter','src ip 10.0.0.1')")
        c.commit();c.close()
        db=DB();db.init()
        r=import_nfsen_ng(db,src)
        self.assertGreaterEqual(r["imported"],1)

class T3(unittest.TestCase):
    def test_direction_semantics(self):
        # Customer 84 downloads 1000 (router->customer: in=58,out=84)
        # and uploads 500 (customer->router: in=84,out=58).
        a = parse_nfdump_csv(CSV)
        self.assertEqual(a[84]["out_bytes"], 1000)  # download
        self.assertEqual(a[84]["in_bytes"], 500)    # upload
    def test_device_total_single_bucket(self):
        from app import server
        db = DB(); db.init(); server.db = db
        db.q("INSERT INTO buckets VALUES (?,?,?,?,?,?,?)", (4102444800, 58, 180000000, 90000000, 0, 0, 0))
        db.q("INSERT INTO buckets VALUES (?,?,?,?,?,?,?)", (4102444800, 84, 90000000, 180000000, 0, 0, 0))
        db.q("INSERT INTO buckets VALUES (?,?,?,?,?,?,?)", (4102444620, 84, 999999999, 999999999, 0, 0, 0))
        if db.sqlite: db.conn.commit()
        d = server.device_totals()
        self.assertEqual(d["bucket_ts"], 4102444800)
        self.assertEqual(d["download_bps"], 270000000*8/180)
        self.assertEqual(d["upload_bps"], 270000000*8/180)
        # Same flows in+out: throughput is ONE side (nfsen-ng total),
        # combined counts both sides. Never download==upload as totals.
        self.assertEqual(d["throughput_bps"], 270000000*8/180)
        self.assertEqual(d["ingress_bps"], d["egress_bps"])
        self.assertEqual(d["combined_bps"], 2*270000000*8/180)

class T4(unittest.TestCase):
    def test_health_fields_filled(self):
        import app.collector as c
        db = DB(); db.init()
        db.q("INSERT INTO buckets VALUES (?,?,?,?,?,?,?)",
             (4102531200, 58, 1000, 2000, 36000, 0, 18000))
        db.q("INSERT INTO daily VALUES (?,?,?,?,?,?,?)",
             ("2100-01-01", 58, 1000, 2000, 36000, 0, 18000))
        if db.sqlite: db.conn.commit()
        old = c.NFLOW_DIR; c.NFLOW_DIR = "/tmp"
        try:
            open("/tmp/nfcapd.current.1", "w").write("x")
            h = health(db)
        finally:
            c.NFLOW_DIR = old; os.remove("/tmp/nfcapd.current.1")
        self.assertIn(h["status"], ("running", "down"))
        self.assertIsNotNone(h["last_flow_at"])
        self.assertEqual(h["flows_per_sec"], 100.0)
        self.assertEqual(h["packets_per_sec"], 200.0)
        self.assertTrue(h["database"].startswith("ok"))
        self.assertGreaterEqual(h["interfaces"], 1)
        self.assertIn("dropped_flows", h)
        self.assertIn("uptime_seconds", h)
        self.assertTrue(h["version"])
