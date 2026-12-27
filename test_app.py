#!/usr/bin/env python3
"""Unit tests for the NfSen Traffic API helpers (no server needed)."""
import os
import sys
import tempfile
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app


class DateParsing(unittest.TestCase):
    def test_gregorian(self):
        self.assertEqual(app.parse_datetime("2026-12-01"),
                         datetime(2026, 12, 1, 0, 0, 0))
        self.assertEqual(app.parse_datetime("2026-12-01 10:30:00"),
                         datetime(2026, 12, 1, 10, 30, 0))

    def test_end_of_day(self):
        self.assertEqual(app.parse_datetime("2026-12-01", end_of_day=True),
                         datetime(2026, 12, 1, 23, 59, 59))

    def test_jalali(self):
        # 27 Azar 1405 == 18 December 2026
        self.assertEqual(app.parse_datetime("1405/09/27"),
                         datetime(2026, 12, 18, 0, 0, 0))
        # 1 Farvardin 1405 == 21 March 2026
        self.assertEqual(app.parse_datetime("1405/01/01"),
                         datetime(2026, 3, 21, 0, 0, 0))


class Interfaces(unittest.TestCase):
    def test_load(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("NFSEN_INTERFACES=Cisco7606:25:Port-channel1.2008,"
                     "Cisco7606:60:Port-channel2.1351 (Uplink-Main)\n")
            path = fh.name
        try:
            data = app.load_interfaces(path)
        finally:
            os.unlink(path)
        self.assertEqual(data["Port-channel2.1351"][1], 60)
        self.assertEqual(data["25"][1], 25)


class NfdumpParsing(unittest.TestCase):
    CSV = (
        "ts,te,td,pr,sa,sp,da,dp,ipkt,ibyt,opkt,obyt,in,out\n"
        # upload: in=60, 1000 bytes, fully inside the range
        "2026-12-01 10:00:00.000,2026-12-01 10:01:00.000,60,6,"
        "10.0.0.1,1234,8.8.8.8,443,10,1000,0,0,60,40\n"
        # download: out=60, 2000 bytes, fully inside the range
        "2026-12-01 10:02:00.000,2026-12-01 10:03:00.000,60,6,"
        "8.8.8.8,443,10.0.0.1,1234,20,2000,0,0,40,60\n"
        # unrelated interface, must be ignored
        "2026-12-01 10:04:00.000,2026-12-01 10:05:00.000,60,6,"
        "1.1.1.1,53,2.2.2.2,53,5,500,0,0,25,40\n"
        # half overlapping the end of the range: 400 -> 200 bytes
        "2026-12-01 23:59:00.000,2026-12-02 00:01:00.000,120,6,"
        "10.0.0.1,1234,8.8.8.8,443,4,400,0,0,60,40\n"
    )

    def test_totals(self):
        start = datetime(2026, 12, 1, 0, 0, 0)
        end = datetime(2026, 12, 1, 23, 59, 59)
        up, down, up_pkt, down_pkt, flows = app._parse_multi(
            self.CSV, {60}, start, end)[60]
        self.assertAlmostEqual(up, 1200, delta=5)
        self.assertEqual(down, 2000)
        self.assertAlmostEqual(flows, 2.5, delta=0.1)




class TestBatchCache(unittest.TestCase):
    def test_batch_uses_cache(self):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            flow_dir = os.path.join(tmp, "2026", "12", "18")
            os.makedirs(flow_dir)
            for stamp in ("202612180000", "202612180005"):
                open(os.path.join(flow_dir, "nfcapd." + stamp), "w").close()
            calls = os.path.join(tmp, "calls")
            fake = os.path.join(tmp, "fake-nfdump")
            with open(fake, "w") as fh:
                fh.write("#!/bin/bash\n"
                         "echo x >> %s\n" % calls +
                         "printf 'ts,te,td,pr,ipkt,ibyt,in,out,fl\n"
                         "2026-12-18 00:00:00.000,2026-12-18 00:05:00.000,"
                         "300,6,10,1000,60,84,2\n"
                         "2026-12-18 00:00:00.000,2026-12-18 00:05:00.000,"
                         "300,6,20,2000,84,60,3\n'\n")
            os.chmod(fake, 0o755)
            old = (app.NFLOW_DIR, app.NFDUMP_BIN, app.CACHE_DB,
                   app.load_interfaces_mysql)
            app.NFLOW_DIR, app.NFDUMP_BIN = tmp, fake
            app.CACHE_DB = os.path.join(tmp, "cache.sqlite")
            app.load_interfaces_mysql = lambda: {
                "Port-channel2.1351": ("Cisco7606", 60, "Port-channel2.1351"),
                "Port-channel2.2026": ("Cisco7606", 84, "Port-channel2.2026")}
            try:
                start, end = datetime(2026, 12, 18), datetime(2026, 12, 18, 23, 59, 59)
                first = app.traffic_batch(
                    ["Port-channel2.1351", "Port-channel2.2026"], start, end)
                second = app.traffic_batch(
                    ["Port-channel2.1351", "Port-channel2.2026"], start, end)
            finally:
                (app.NFLOW_DIR, app.NFDUMP_BIN, app.CACHE_DB,
                 app.load_interfaces_mysql) = old
            self.assertEqual(first, second)
            self.assertEqual(first[0]["upload_bytes"], 2000)
            self.assertEqual(first[0]["download_bytes"], 4000)
            self.assertEqual(first[1]["upload_bytes"], 4000)
            # 2 buckets read once; second request fully cached
            self.assertEqual(len(open(calls).read().splitlines()), 2)


class InterfaceCrud(unittest.TestCase):
    def setUp(self):
        self.queries = []
        self.rows = [app._row_dict("Cisco7606", 60,
                                   "Port-channel2.1351", "RESPINA-IXP")]
        self.old_query = app._mysql_query
        app._mysql_query = self.fake_query

    def tearDown(self):
        app._mysql_query = self.old_query

    def fake_query(self, query):
        self.queries.append(query)
        if query.startswith("SELECT"):
            rows = self.rows
            if "ifindex = " in query:
                wanted = int(query.rsplit("ifindex = ", 1)[1]
                             .split()[0])
                rows = [r for r in rows if r["ifindex"] == wanted]
            elif "ifname = " in query:
                rows = [r for r in rows
                        if ("'%s'" % r["ifname"]) in query]
            return "".join(
                "%s\t%d\t%s\t%s\n" % (r["router"], r["ifindex"],
                                      r["ifname"], r["description"])
                for r in rows)
        return ""

    def test_list_from_mysql(self):
        items = app.list_interfaces_mysql()
        self.assertEqual(items[0]["ifindex"], 60)
        self.assertEqual(items[0]["interface_name"],
                         "Port-channel2.1351")
        self.assertEqual(items[0]["description"], "RESPINA-IXP")

    def test_create(self):
        row = app.create_interface(
            {"ifindex": 84, "interface_name": "Port-channel2.2026",
             "description": "Customer-A"})
        self.assertTrue(any(q.startswith("INSERT INTO interfaces")
                            for q in self.queries))
        self.assertEqual(row["ifindex"], 84)

    def test_create_duplicate_rejected(self):
        with self.assertRaises(app.InterfaceError) as ctx:
            app.create_interface(
                {"ifindex": 60, "interface_name": "Port-channel9.1"})
        self.assertEqual(ctx.exception.status, 409)

    def test_create_invalid_rejected(self):
        with self.assertRaises(app.InterfaceError):
            app.create_interface(
                {"ifindex": "x", "interface_name": "Port-channel9.1"})
        with self.assertRaises(app.InterfaceError):
            app.create_interface(
                {"ifindex": 90, "interface_name": "bad;name"})

    def test_update(self):
        row = app.update_interface(
            60, {"interface_name": "Port-channel2.1352",
                 "description": "New-Desc"})
        self.assertTrue(any(q.startswith("UPDATE interfaces SET")
                            for q in self.queries))
        self.assertEqual(row["ifindex"], 60)

    def test_update_missing_rejected(self):
        with self.assertRaises(app.InterfaceError) as ctx:
            app.update_interface(999, {"description": "x"})
        self.assertEqual(ctx.exception.status, 404)

    def test_delete(self):
        row = app.delete_interface(60, {})
        self.assertTrue(any(q.startswith("DELETE FROM interfaces")
                            for q in self.queries))
        self.assertEqual(row["ifname"], "Port-channel2.1351")

    def test_delete_missing_rejected(self):
        with self.assertRaises(app.InterfaceError) as ctx:
            app.delete_interface(999, {})
        self.assertEqual(ctx.exception.status, 404)

    def test_reload_trigger(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = app.RELOAD_TRIGGER
            app.RELOAD_TRIGGER = os.path.join(tmp, "reload-interfaces")
            try:
                self.assertTrue(app.request_nfsen_reload())
                self.assertTrue(os.path.exists(app.RELOAD_TRIGGER))
                first = open(app.RELOAD_TRIGGER).read()
                self.assertTrue(app.request_nfsen_reload())
                self.assertTrue(open(app.RELOAD_TRIGGER).read() >= first)
            finally:
                app.RELOAD_TRIGGER = old


class Health(unittest.TestCase):
    """Gap/disk logic of /health with temp dirs and monkeypatching."""

    NOW = 1_800_000_000  # fixed epoch; file mtimes are set relative

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.old = (app.NFLOW_DIR, app.NFCAPD_PID, app.disk_usage,
                    app._pgrep_nfcapd, app._is_nfcapd_pid)
        app.NFLOW_DIR = self.root
        app.NFCAPD_PID = os.path.join(self.root, "nfcapd.pid")
        app._pgrep_nfcapd = lambda: None
        app._is_nfcapd_pid = lambda pid: True
        self.set_disk(used=50, free=50)
        self.set_running(True)

    def tearDown(self):
        (app.NFLOW_DIR, app.NFCAPD_PID, app.disk_usage,
         app._pgrep_nfcapd, app._is_nfcapd_pid) = self.old

    def set_disk(self, used, free):
        total = used + free
        app.disk_usage = lambda path: app.shutil._ntuple_diskusage(
            total, used, free)

    def set_running(self, running):
        if running:
            with open(app.NFCAPD_PID, "w") as fh:
                fh.write("%d\n" % os.getpid())
        elif os.path.exists(app.NFCAPD_PID):
            os.unlink(app.NFCAPD_PID)

    def make_file(self, relpath, age_seconds):
        path = os.path.join(self.root, relpath)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "w").close()
        stamp = self.NOW - age_seconds
        os.utime(path, (stamp, stamp))
        return path

    def health(self):
        return app.health_status(now=self.NOW)

    def test_fresh_file_ok(self):
        self.make_file("2026/12/26/nfcapd.202612261100", 120)
        result = self.health()
        self.assertTrue(result["ok"])
        self.assertFalse(result["gap"])
        self.assertEqual(result["nfcapd"]["newest_file"],
                         "nfcapd.202612261100")
        self.assertEqual(result["nfcapd"]["newest_file_age_seconds"], 120)
        self.assertTrue(result["nfcapd"]["running"])
        self.assertEqual(result["disk"]["used_percent"], 50.0)
        self.assertFalse(result["disk"]["warning"])
        self.assertFalse(result["disk"]["critical"])

    def test_old_file_is_gap(self):
        self.make_file("2026/12/23/nfcapd.202612230127", 3600)
        result = self.health()
        self.assertTrue(result["gap"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["nfcapd"]["newest_file_age_seconds"], 3600)

    def test_no_files_is_gap(self):
        result = self.health()
        self.assertTrue(result["gap"])
        self.assertFalse(result["ok"])
        self.assertIsNone(result["nfcapd"]["newest_file"])
        self.assertIsNone(result["nfcapd"]["newest_file_age_seconds"])

    def test_current_file_does_not_hide_gap(self):
        # Bucket still being written is fresh, but no finished file
        # for an hour: that is exactly a stuck collector.
        self.make_file("2026/12/26/nfcapd.202612261000", 3600)
        self.make_file("2026/12/26/nfcapd.current.12345", 10)
        result = self.health()
        self.assertTrue(result["gap"])
        self.assertEqual(result["nfcapd"]["current_file"],
                         "nfcapd.current.12345")
        self.assertEqual(result["nfcapd"]["current_file_age_seconds"], 10)

    def test_newest_day_wins_and_empty_today_skipped(self):
        self.make_file("2026/12/24/nfcapd.202612242359", 90000)
        os.makedirs(os.path.join(self.root, "2026/12/26"))
        self.make_file("2026/12/25/nfcapd.202612252355", 300)
        result = self.health()
        self.assertEqual(result["nfcapd"]["newest_file"],
                         "nfcapd.202612252355")
        self.assertFalse(result["gap"])

    def test_flat_storage(self):
        self.make_file("nfcapd.202612261100", 60)
        result = self.health()
        self.assertTrue(result["ok"])
        self.assertEqual(result["nfcapd"]["newest_file"],
                         "nfcapd.202612261100")

    def test_disk_warning_not_critical(self):
        self.make_file("nfcapd.202612261100", 60)
        self.set_disk(used=85, free=15)
        result = self.health()
        self.assertTrue(result["disk"]["warning"])
        self.assertFalse(result["disk"]["critical"])
        self.assertTrue(result["ok"])

    def test_disk_critical_not_ok(self):
        self.make_file("nfcapd.202612261100", 60)
        self.set_disk(used=95, free=5)
        result = self.health()
        self.assertTrue(result["disk"]["critical"])
        self.assertFalse(result["ok"])
        self.assertFalse(result["gap"])

    def test_dead_nfcapd_not_ok(self):
        self.make_file("nfcapd.202612261100", 60)
        self.set_running(False)
        result = self.health()
        self.assertFalse(result["nfcapd"]["running"])
        self.assertIsNone(result["nfcapd"]["pid"])
        self.assertFalse(result["ok"])

    def test_stale_pidfile_falls_back_to_pgrep(self):
        self.make_file("nfcapd.202612261100", 60)
        with open(app.NFCAPD_PID, "w") as fh:
            fh.write("99999999\n")  # dead pid
        app._pgrep_nfcapd = lambda: os.getpid()
        result = self.health()
        self.assertTrue(result["nfcapd"]["running"])
        self.assertEqual(result["nfcapd"]["pid"], os.getpid())
        self.assertTrue(result["ok"])


class TokenLastUsed(unittest.TestCase):
    """Last successful token auth is stamped fail-open for the panel's
    Last used display; auth verdicts and responses never change."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "token-last-used")
        self.saved = (app.API_TOKEN, app.TOKEN_LAST_USED_FILE,
                      app._token_last_used_attempt)
        app.API_TOKEN = "test-token"
        app.TOKEN_LAST_USED_FILE = self.path
        app._token_last_used_attempt = 0.0

    def tearDown(self):
        (app.API_TOKEN, app.TOKEN_LAST_USED_FILE,
         app._token_last_used_attempt) = self.saved

    def handler(self, headers):
        h = app.Handler.__new__(app.Handler)
        h.headers = headers
        return h

    def test_successful_auth_writes_timestamp(self):
        h = self.handler({"Authorization": "Bearer test-token"})
        self.assertTrue(h.authorized())
        ts = int(open(self.path).read().strip())
        self.assertGreater(ts, 0)

    def test_failed_auth_writes_nothing(self):
        h = self.handler({"Authorization": "Bearer wrong"})
        self.assertFalse(h.authorized())
        self.assertFalse(os.path.exists(self.path))
        h = self.handler({})
        self.assertFalse(h.authorized())
        self.assertFalse(os.path.exists(self.path))

    def test_write_failure_is_fail_open(self):
        blocker = os.path.join(self.dir, "blocker")
        open(blocker, "w").close()  # a file where a directory is needed
        app.TOKEN_LAST_USED_FILE = os.path.join(blocker, "token-last-used")
        h = self.handler({"X-API-Token": "test-token"})
        self.assertTrue(h.authorized())  # auth unaffected by write error

    def test_throttle(self):
        app.record_token_last_used(now=1000000)
        self.assertEqual(open(self.path).read().strip(), "1000000")
        app.record_token_last_used(now=1000005)  # inside throttle window
        self.assertEqual(open(self.path).read().strip(), "1000000")
        app.record_token_last_used(now=1000020)  # past the window
        self.assertEqual(open(self.path).read().strip(), "1000020")

    def test_health_never_exposes_last_used(self):
        app.record_token_last_used(now=1000000)
        self.assertNotIn("last_used", str(app.health_status()))


if __name__ == "__main__":
    unittest.main()
