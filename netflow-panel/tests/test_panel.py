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

class T5(unittest.TestCase):
    def test_parse_flow_csv_real_header(self):
        from app.server import parse_flow_csv
        rows = parse_flow_csv(REAL_CSV)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["src"], "10.0.0.1")
        self.assertEqual(rows[0]["dst"], "10.0.0.2")
        self.assertEqual(rows[0]["bytes"], 1000)
        self.assertEqual(rows[0]["packets"], 10)
    def test_all_endpoints_with_fixture(self):
        import json, threading, urllib.request, urllib.error
        from http.server import ThreadingHTTPServer
        from app import server
        from app.db import hash_password
        db = DB(); db.init(); server.db = db
        if not db.one("SELECT id FROM users WHERE username='t5'"):
            db.q("INSERT INTO users(username,password_hash,role,created_at) VALUES (?,?,?,?)",
                 ("t5", hash_password("password123"), "admin", 0))
        ts = 4102444800
        db.q("INSERT OR REPLACE INTO buckets VALUES (?,?,?,?,?,?,?)", (ts,58,180000000,90000000,1000,500,100))
        db.q("INSERT OR REPLACE INTO daily VALUES (?,?,?,?,?,?,?)", ("2100-01-01",58,180000000,90000000,1000,500,100))
        db.q("INSERT OR REPLACE INTO hourly VALUES (?,?,?,?,?,?,?)", (ts,58,180000000,90000000,1000,500,100))
        if db.sqlite: db.conn.commit()
        # fake nfdump + capture files in two day dirs
        import app.collector as c
        base = tempfile.mkdtemp()
        for day, name in [("2100/01/01","nfcapd.210001010000"),("2100/01/02","nfcapd.210001020000")]:
            os.makedirs(os.path.join(base,day), exist_ok=True)
            open(os.path.join(base,day,name),"w").write("x")
        fake = os.path.join(base,"nfdump")
        open(fake,"w").write("#!/bin/sh\ncat <<'EOF'\n"+REAL_CSV+"EOF\n")
        os.chmod(fake,0o755)
        old_dir, old_bin = c.NFLOW_DIR, os.environ.get("NFDUMP_BIN")
        c.NFLOW_DIR = base; os.environ["NFDUMP_BIN"] = fake
        server._NFDUMP_CACHE.clear()
        httpd = ThreadingHTTPServer(("127.0.0.1",0), server.H)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever,daemon=True).start()
        try:
            def req(path, data=None, cookie=None):
                r = urllib.request.Request(f"http://127.0.0.1:{port}"+path,
                    data=json.dumps(data).encode() if data else None,
                    headers={"Content-Type":"application/json",**( {"Cookie":cookie} if cookie else {})})
                try:
                    with urllib.request.urlopen(r,timeout=10) as resp:
                        return resp.status, json.loads(resp.read() or b"{}"), resp.headers.get("Set-Cookie","")
                except urllib.error.HTTPError as e:
                    return e.code, json.loads(e.read() or b"{}"), ""
            st,body,cookie = req("/api/auth/login",{"username":"t5","password":"password123"})
            self.assertEqual(st,200)
            cookie = cookie.split(";")[0]
            for path in ["/api/me","/api/live","/api/interfaces","/api/series",
                         "/api/daily","/api/usage?granularity=hour","/api/usage?granularity=day",
                         "/api/usage?granularity=month","/api/usage?granularity=year",
                         "/api/top?stat=srcip&limit=25","/api/flows?limit=50",
                         "/api/conversations?limit=25","/api/alerts","/api/sources",
                         "/api/db-size","/api/settings","/api/filters","/api/alert-rules",
                         "/api/dashboards","/api/users","/api/keys","/api/health"]:
                st,body,_ = req(path,cookie=cookie)
                self.assertEqual(st,200,f"{path}: {body}")
                if path.startswith(("/api/top","/api/flows","/api/conversations")):
                    self.assertGreaterEqual(len(body["rows"]),1,path)
                    self.assertGreater(body["rows"][0]["bytes"],0,path)
                if path.startswith("/api/usage"):
                    self.assertGreaterEqual(len(body["rows"]),1,path)
        finally:
            httpd.shutdown(); c.NFLOW_DIR = old_dir
            if old_bin: os.environ["NFDUMP_BIN"]=old_bin
            else: os.environ.pop("NFDUMP_BIN",None)

class T6(unittest.TestCase):
    def test_mysql_literal_percent_escaped(self):
        # Regression: PyMySQL %-formatting choked on DATE_FORMAT '%Y-%m-%d'
        # (ValueError: unsupported format character 'Y'). DB.q must escape
        # literal % to %% for MySQL, for every usage granularity format.
        captured = {}
        class FakeCur:
            def execute(self, sql, args): captured["sql"], captured["args"] = sql, args
            def fetchall(self): return []
            def fetchone(self): return None
        class FakeConn:
            def ping(self, reconnect=False): pass
            def cursor(self): return FakeCur()
            def close(self): pass
        db = DB.__new__(DB)
        import threading as _t
        db.sqlite = False; db.ph = "%s"; db._lock = _t.RLock(); db.conn = FakeConn()
        for fmt in ("%Y-%m-%d %H:00", "%Y-%m-%d", "%Y-%m", "%Y"):
            db.q(f"SELECT DATE_FORMAT(day,'{fmt}') period FROM daily WHERE day BETWEEN ? AND ?",
                 ("2026-12-13", "2026-12-26"))
            # Simulate PyMySQL client-side interpolation: must not raise,
            # and the SQL sent to MySQL must contain the single-% format.
            rendered = captured["sql"] % captured["args"]
            self.assertIn(f"'{fmt}'", rendered)

class T7(unittest.TestCase):
    def test_interface_meta_crud_search(self):
        import json, threading, urllib.request, urllib.error
        from http.server import ThreadingHTTPServer
        from app import server
        from app.db import hash_password
        db = DB(); db.init(); server.db = db
        if not db.one("SELECT id FROM users WHERE username='t7'"):
            db.q("INSERT INTO users(username,password_hash,role,created_at) VALUES (?,?,?,?)",
                 ("t7", hash_password("password123"), "admin", 0))
        db.q("DELETE FROM interfaces_meta WHERE ifindex IN (777,778)")
        if db.sqlite: db.conn.commit()
        httpd = ThreadingHTTPServer(("127.0.0.1",0), server.H)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever,daemon=True).start()
        try:
            def req(path, data=None, cookie="", method=None):
                r = urllib.request.Request(f"http://127.0.0.1:{port}"+path,
                    data=json.dumps(data).encode() if data is not None else None,
                    headers={"Content-Type":"application/json",**({"Cookie":cookie} if cookie else {})},
                    method=method or ("POST" if data is not None else "GET"))
                try:
                    with urllib.request.urlopen(r,timeout=10) as resp:
                        return resp.status, json.loads(resp.read() or b"{}"), resp.headers.get("Set-Cookie","")
                except urllib.error.HTTPError as e:
                    return e.code, json.loads(e.read() or b"{}"), ""
            st,body,cookie = req("/api/auth/login",{"username":"t7","password":"password123"})
            self.assertEqual(st,200)
            cookie = cookie.split(";")[0]
            st,body,_ = req("/api/interface-meta",
                {"ifindex":777,"interface_name":"Port-channel2.777","description":"Test customer"},cookie)
            self.assertEqual(st,201,body)
            st,body,_ = req("/api/interface-meta",
                {"ifindex":777,"interface_name":"dup","description":""},cookie)
            self.assertEqual(st,409,body)
            st,body,_ = req("/api/interface-meta?q=test%20cust",cookie=cookie)
            self.assertEqual([r["ifindex"] for r in body["interfaces"]],[777])
            st,body,_ = req("/api/interface-meta/777",
                {"interface_name":"Port-channel2.778","description":"Renamed"},cookie,method="PUT")
            self.assertEqual(st,200,body)
            st,body,_ = req("/api/interface-meta?q=778",cookie=cookie)
            self.assertEqual(body["interfaces"][0]["interface_name"],"Port-channel2.778")
            self.assertTrue(body["interfaces"][0]["manual"])
            # collector sync must not overwrite manual rows
            from app.collector import sync_interfaces
            sync_interfaces(db)
            row = db.one("SELECT interface_name FROM interfaces_meta WHERE ifindex=777")
            self.assertEqual(row["interface_name"],"Port-channel2.778")
            st,body,_ = req("/api/interface-meta/777",cookie=cookie,method="DELETE")
            self.assertEqual(st,200,body)
            self.assertIsNone(db.one("SELECT ifindex FROM interfaces_meta WHERE ifindex=777"))
        finally:
            httpd.shutdown()

class T8(unittest.TestCase):
    def test_devices_crud_and_dashboard_device(self):
        import json, threading, urllib.request, urllib.error
        from http.server import ThreadingHTTPServer
        from app import server
        from app.db import hash_password
        db = DB(); db.init(); server.db = db
        if not db.one("SELECT id FROM users WHERE username='t8'"):
            db.q("INSERT INTO users(username,password_hash,role,created_at) VALUES (?,?,?,?)",
                 ("t8", hash_password("password123"), "admin", 0))
        db.q("DELETE FROM devices WHERE name='test-router-8'")
        if db.sqlite: db.conn.commit()
        httpd = ThreadingHTTPServer(("127.0.0.1",0), server.H)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever,daemon=True).start()
        try:
            def req(path, data=None, cookie="", method=None):
                r = urllib.request.Request(f"http://127.0.0.1:{port}"+path,
                    data=json.dumps(data).encode() if data is not None else None,
                    headers={"Content-Type":"application/json",**({"Cookie":cookie} if cookie else {})},
                    method=method or ("POST" if data is not None else "GET"))
                try:
                    with urllib.request.urlopen(r,timeout=10) as resp:
                        return resp.status, json.loads(resp.read() or b"{}"), resp.headers.get("Set-Cookie","")
                except urllib.error.HTTPError as e:
                    return e.code, json.loads(e.read() or b"{}"), ""
            st,body,cookie = req("/api/auth/login",{"username":"t8","password":"password123"})
            self.assertEqual(st,200); cookie = cookie.split(";")[0]
            st,body,_ = req("/api/devices",{"name":"test-router-8","ip":"10.0.0.8",
                "flow_dir":"/data/nfsen-ng/live/test-router-8","udp_port":9996,
                "description":"test","active":1},cookie)
            self.assertEqual(st,201,body); did = body["id"]
            st,body,_ = req("/api/devices",{"name":"test-router-8"},cookie)
            self.assertEqual(st,409,body)
            st,body,_ = req("/api/dashboards",{"name":"per-device","device":"test-router-8","panels":[]},cookie)
            self.assertEqual(st,201,body)
            st,body,_ = req("/api/devices",cookie=cookie)
            mine = [d for d in body["devices"] if d["name"]=="test-router-8"][0]
            self.assertEqual(mine["dashboards"],1)
            self.assertIn(mine["status"],("connected","configured"))
            st,body,_ = req(f"/api/devices/{did}",{"name":"test-router-8","ip":"10.0.0.9",
                "flow_dir":"/data/x","udp_port":9997,"description":"edited","active":0},cookie,method="PUT")
            self.assertEqual(st,200,body)
            st,body,_ = req("/api/devices",cookie=cookie)
            mine = [d for d in body["devices"] if d["name"]=="test-router-8"][0]
            self.assertEqual(mine["status"],"disabled")
            st,body,_ = req(f"/api/devices/{did}",cookie=cookie,method="DELETE")
            self.assertEqual(st,200,body)
        finally:
            httpd.shutdown()
