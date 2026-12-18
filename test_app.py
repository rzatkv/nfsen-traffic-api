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
        up, down, up_pkt, down_pkt, flows = app.parse_nfdump_csv(
            self.CSV, 60, start, end)
        self.assertAlmostEqual(up, 1200, delta=5)
        self.assertEqual(down, 2000)
        self.assertEqual(flows, 3)


if __name__ == "__main__":
    unittest.main()
