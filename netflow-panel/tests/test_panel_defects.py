"""2026-12-27 defect round: Devices/API Docs routes, last sign-in,
API-key Last used/Expires, seeded device IP backfill."""
import http.client, json, os, re, sqlite3, sys, tempfile, threading, unittest
from http.server import ThreadingHTTPServer

DBPATH = tempfile.mktemp(suffix=".db")
os.environ["NETFLOW_DB"] = "sqlite:" + DBPATH
os.environ.pop("EXPORTER_IP", None)
os.environ.pop("ROUTER_IP", None)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.db import DB, hash_password, now
import app.db as _dbmod
_dbmod.DB_URL = "sqlite:" + DBPATH  # win over any earlier test module env
from app import server

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

class OldSchemaMigration(unittest.TestCase):
    def test_a_migration_and_ip_backfill(self):
        # Pre-existing (old) schema: no last_login_at / expires_at / manual,
        # seeded Cisco7606 with empty IP, plus a manual device with an IP.
        global DBPATH
        DBPATH = tempfile.mktemp(suffix=".db")  # fresh file, other suites may share env
        _dbmod.DB_URL = "sqlite:" + DBPATH
        c = sqlite3.connect(DBPATH)
        c.executescript("""
        CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'viewer',
          active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL);
        CREATE TABLE api_keys(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
          key_hash TEXT UNIQUE NOT NULL, prefix TEXT NOT NULL, scopes TEXT NOT NULL DEFAULT 'read',
          active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, last_used_at INTEGER NULL);
        CREATE TABLE devices(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL,
          ip TEXT NOT NULL DEFAULT '', flow_dir TEXT NOT NULL DEFAULT '',
          udp_port INTEGER NOT NULL DEFAULT 9996, description TEXT NOT NULL DEFAULT '',
          active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
        """)
        c.execute("INSERT INTO devices(name,ip,flow_dir,created_at,updated_at) VALUES('Cisco7606','','/data/nfsen-ng/live/Cisco7606',1,1)")
        c.execute("INSERT INTO devices(name,ip,flow_dir,created_at,updated_at) VALUES('edge','10.0.0.9','/data/x',1,1)")
        c.commit(); c.close()
        db = DB(); db.init()
        dev = db.one("SELECT * FROM devices WHERE name='Cisco7606'")
        self.assertEqual(dev["ip"], "172.16.1.233")          # backfilled
        self.assertEqual(db.one("SELECT ip FROM devices WHERE name='edge'")["ip"], "10.0.0.9")
        # Manual edit wins forever after: clear IP manually, re-init, stays empty.
        db.q("UPDATE devices SET ip='', manual=1 WHERE name='Cisco7606'")
        db.conn.commit()
        db2 = DB(); db2.init()
        self.assertEqual(db2.one("SELECT ip FROM devices WHERE name='Cisco7606'")["ip"], "")
        db2.q("UPDATE devices SET ip='172.16.1.233', manual=0 WHERE name='Cisco7606'")
        db2.conn.commit()
        # New columns exist on migrated tables.
        cols = [r["name"] for r in db2.all("PRAGMA table_info(users)")]
        self.assertIn("last_login_at", cols)
        cols = [r["name"] for r in db2.all("PRAGMA table_info(api_keys)")]
        self.assertIn("expires_at", cols)
        server.db = db2
        self.db = db2

    def test_b_http_flows(self):
        db = server.db
        if not db.one("SELECT id FROM users WHERE username='admin'"):
            db.q("INSERT INTO users(username,password_hash,role,active,created_at) VALUES(?,?,?,1,?)",
                 ("admin", hash_password("admin-pass-123"), "admin", now()))
            db.conn.commit()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), server.H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        cookie = {}
        def req(method, path, body=None, headers=None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            h = {"Content-Type": "application/json"}
            if cookie.get("c"): h["Cookie"] = cookie["c"]
            if headers: h.update(headers)
            conn.request(method, path, json.dumps(body) if body is not None else None, h)
            r = conn.getresponse(); data = r.read()
            sc = r.getheader("Set-Cookie")
            if sc: cookie["c"] = sc.split(";")[0]
            return r.status, json.loads(data or b"{}")
        try:
            st, me = req("POST", "/api/auth/login", {"username": "admin", "password": "admin-pass-123"})
            self.assertEqual(st, 200)
            self.assertTrue(me["last_login_at"])             # recorded at login
            st, users = req("GET", "/api/users")
            admin = [u for u in users["users"] if u["username"] == "admin"][0]
            self.assertTrue(admin["last_login_at"])          # shown, not Never
            self.assertEqual(admin["last_login"], admin["last_login_at"])
            st, me2 = req("GET", "/api/me")
            self.assertTrue(me2["last_login_at"])
            # Devices: seeded IP visible, CRUD works, bad IP rejected.
            st, devs = req("GET", "/api/devices")
            self.assertEqual(st, 200)
            cisco = [d for d in devs["devices"] if d["name"] == "Cisco7606"][0]
            self.assertEqual(cisco["ip"], "172.16.1.233")
            st, bad = req("POST", "/api/devices", {"name": "x", "ip": "999.1.1.1"})
            self.assertEqual(st, 400)
            st, created = req("POST", "/api/devices",
                              {"name": "edge2", "ip": "172.16.1.241", "udp_port": 9996})
            self.assertEqual(st, 201)
            st, _ = req("PUT", f"/api/devices/{created['id']}",
                        {"name": "edge2", "ip": "172.16.1.242", "udp_port": 9997, "enabled": True})
            self.assertEqual(st, 200)
            st, devs = req("GET", "/api/devices")
            self.assertEqual([d for d in devs["devices"] if d["name"] == "edge2"][0]["ip"],
                             "172.16.1.242")
            st, _ = req("DELETE", f"/api/devices/{created['id']}")
            self.assertEqual(st, 200)
            # API keys: expiry persists, last_used updates, expired rejected.
            exp = now() + 86400
            st, k = req("POST", "/api/keys", {"name": "t1", "role": "viewer", "expires_at": exp})
            self.assertEqual(st, 201)
            secret = k["key"]
            st, keys = req("GET", "/api/keys")
            row = [x for x in keys["keys"] if x["name"] == "t1"][0]
            self.assertEqual(row["expires_at"], exp)
            self.assertIsNone(row["last_used_at"])
            st, _ = req("GET", "/api/v1/interfaces", headers={"Authorization": "Bearer " + secret})
            self.assertEqual(st, 200)
            st, keys = req("GET", "/api/keys")
            row = [x for x in keys["keys"] if x["name"] == "t1"][0]
            self.assertTrue(row["last_used_at"])             # Last used now real
            st, k2 = req("POST", "/api/keys", {"name": "old", "expires_at": now() - 10})
            saved = cookie.pop("c", None)  # key-only request, no session
            st, _ = req("GET", "/api/v1/interfaces",
                        headers={"Authorization": "Bearer " + k2["key"]})
            cookie["c"] = saved
            self.assertEqual(st, 401)                        # expired enforced
            st, keys = req("GET", "/api/keys")
            for row in keys["keys"]:                         # both fields always present
                self.assertIn("last_used_at", row)
                self.assertIn("expires_at", row)
        finally:
            srv.shutdown()

class NavRoutesCovered(unittest.TestCase):
    def test_every_nav_route_has_a_renderer(self):
        index = open(os.path.join(ROOT, "static/index.html")).read()
        appjs = open(os.path.join(ROOT, "static/app.js")).read()
        nav = set(re.findall(r'data-route="([a-z]+)"', index))
        self.assertIn("devices", nav); self.assertIn("docs", nav)
        for route in nav:
            self.assertIn(f"route === '{route}'", appjs, f"no renderer for {route}")
            self.assertIn(f"'{route}'", appjs.split("const known =")[1].split("]")[0],
                          f"{route} missing from known routes")

class PreviousKeyLastUsed(unittest.TestCase):
    """The imported nfsen-traffic-api key shows the Last used recorded by
    that service (FlowDS authenticates there, untouched); absent state
    file keeps Never; other keys unchanged."""

    def setUp(self):
        global DBPATH
        DBPATH = tempfile.mktemp(suffix=".db")
        _dbmod.DB_URL = "sqlite:" + DBPATH
        self.db = DB(); self.db.init()
        server.db = self.db
        self.state = tempfile.mktemp()
        os.environ["NFSEN_API_TOKEN"] = "flowds-token"
        os.environ["NFSEN_API_LAST_USED_FILE"] = self.state
        server.import_previous_key()
        self.db.q("INSERT INTO api_keys(name,key_hash,prefix,scopes,created_at) "
                  "VALUES('other','x','nf_x','read',1)")
        self.db.conn.commit()

    def tearDown(self):
        os.environ.pop("NFSEN_API_TOKEN", None)
        os.environ.pop("NFSEN_API_LAST_USED_FILE", None)
        if os.path.exists(self.state):
            os.unlink(self.state)

    def keys(self):
        h = server.H.__new__(server.H)
        out = {}
        h.send_json = lambda obj, code=200: out.update(obj)
        h.crud_keys("GET", "/api/keys")
        return {k["name"]: k for k in out["keys"]}

    def test_absent_state_file_is_never(self):
        rows = self.keys()
        self.assertIsNone(rows["nfsen-traffic-api (previous)"]["last_used_at"])

    def test_traffic_api_timestamp_shown_for_previous_key_only(self):
        with open(self.state, "w") as fh:
            fh.write("1798356000\n")
        rows = self.keys()
        self.assertEqual(rows["nfsen-traffic-api (previous)"]["last_used_at"],
                         1798356000)
        self.assertIsNone(rows["other"]["last_used_at"])
        self.assertNotIn("key_hash", rows["other"])

    def test_panel_use_newer_than_api_wins(self):
        with open(self.state, "w") as fh:
            fh.write("1000\n")
        self.db.q("UPDATE api_keys SET last_used_at=2000 "
                  "WHERE name='nfsen-traffic-api (previous)'")
        self.db.conn.commit()
        rows = self.keys()
        self.assertEqual(rows["nfsen-traffic-api (previous)"]["last_used_at"], 2000)

    def test_garbage_state_file_is_never(self):
        with open(self.state, "w") as fh:
            fh.write("not-a-number")
        rows = self.keys()
        self.assertIsNone(rows["nfsen-traffic-api (previous)"]["last_used_at"])


if __name__ == "__main__":
    unittest.main()


class OneWayLabelsTest(unittest.TestCase):
    def test_no_in_plus_out_device_labels(self):
        js = open(os.path.join(ROOT, "static", "app.js")).read()
        self.assertNotIn("total (in + out)", js)
        self.assertNotIn("total device (in + out)", js)
        self.assertIn("one-way throughput", js)
        self.assertIn("Total volume (one-way)", js)
        # chart holds last bucket value to bucket end
        self.assertIn("stepMs", js)


class ChartBucketAxisTest(unittest.TestCase):
    """Reza 2026-12-27 16:01: flat block + empty tail in Last 15 min."""

    def test_axis_ends_at_last_bucket_not_now(self):
        js = open(os.path.join(ROOT, "static", "app.js")).read()
        # fetchSeries aligns axis to bucket extent
        self.assertIn("points[points.length - 1].ts + stepSec * 1000", js)
        self.assertIn("from: points[0].ts", js)
        # drawTimeChart clamps axis to last bucket end
        self.assertIn("last + opts.stepMs", js)

    def test_step_rendering_and_single_device_series(self):
        js = open(os.path.join(ROOT, "static", "app.js")).read()
        self.assertIn("stepPath", js)
        self.assertIn("opts.stepMs ? stepPath : smoothPath", js)
        self.assertIn("Throughput — one-way (Download = Upload, same flows)", js)
        self.assertIn("bucket average", js)
