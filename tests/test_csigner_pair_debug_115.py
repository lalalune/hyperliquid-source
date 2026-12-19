"""RE-006 node #115: core tuple Debug for the staking signer pair rebuilt from source."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-node115-csigner-pair-debug"


class TestCsignerPairDebug115(unittest.TestCase):
    def test_manifest_and_offline_lockfile(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())
        rows = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(rows), 10)
        for row in rows:
            digest, rel = row.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_windows_match_records(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        wins = json.loads((PACKET / "windows.json").read_text())["windows"]
        self.assertEqual([(r["id"], r["start"], r["end"]) for r in recs], [(w["id"], w["start"], w["end"]) for w in wins])
        self.assertTrue(all(w["component"] == "foundation" and w["dependency"] == "rust-core" for w in wins))

    def test_verify_self_test(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertIn("PASS windows=1 bytes=451 raw_equal=411 differences_outside_relocations=0 literals_equal=0 callees_equal=4", res.stdout)
        self.assertIn("controls rejected=5/5", res.stdout)


if __name__ == "__main__":
    unittest.main()
