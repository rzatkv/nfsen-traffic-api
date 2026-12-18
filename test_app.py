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


if __name__ == "__main__":
    unittest.main()
