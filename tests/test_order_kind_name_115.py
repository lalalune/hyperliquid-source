"""RE-006 node #115: owned order-kind name constructor (0x4497070) rebuilt from source."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-node115-order-kind-name"


class TestOrderKindName115(unittest.TestCase):
    def test_manifest_and_offline_lockfile(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text(encoding='utf-8'))
        rows = (PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines()
        self.assertGreaterEqual(len(rows), 10)
        for row in rows:
            digest, rel = row.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_windows_match_records(self):
        recs = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["records"]
        wins = json.loads((PACKET / "windows.json").read_text(encoding='utf-8'))["windows"]
        self.assertEqual([(r["id"], r["start"], r["end"]) for r in recs], [(w["id"], w["start"], w["end"]) for w in wins])
        self.assertTrue(all(w["component"] == "orderbook" and "dependency" not in w for w in wins))

    def test_verify_self_test(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertIn("PASS windows=1 bytes=656 raw_equal=560 differences_outside_relocations=0 literals_equal=6 callees_equal=0", res.stdout)
        self.assertIn("controls rejected=7/7", res.stdout)


if __name__ == "__main__":
    unittest.main()
