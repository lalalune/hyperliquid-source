"""RE-001 node #115: Clearinghouse Oracle field writers (psro, pmpo/pmep, mpcg) rebuilt from source."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-oracle-field-writers"


class TestOracleFieldWriters115(unittest.TestCase):
    def test_manifest_and_offline_lockfile(self):
        rows = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual({row.split(None, 1)[1].strip().lstrip("*") for row in rows if row.strip()}, {'README.md', 'bodies.bin', 'objects.py', 'offline.log', 'records.json', 'register.py', 'targets.json', 'verify.py', 'windows.json'})
        for row in rows:
            digest, rel = row.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_windows_match_records(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        wins = json.loads((PACKET / "windows.json").read_text())["windows"]
        self.assertEqual([(r["id"], r["start"], r["end"]) for r in recs], [(w["id"], w["start"], w["end"]) for w in wins])
        self.assertTrue(all(w["component"] == "risk" and "dependency" not in w for w in wins))

    def test_verify_self_test(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertIn("PASS windows=15 bytes=5313 raw_equal=5171 differences_outside_relocations=0 literals_equal=3 callees_equal=2", res.stdout)
        self.assertIn("controls rejected=6/6", res.stdout)


if __name__ == "__main__":
    unittest.main()
