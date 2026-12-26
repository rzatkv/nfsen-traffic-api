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
