"""RE-006 node #115: owned TwapState E field writer (0x2e47ba0) rebuilt from source."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-node115-twap-state-e-field"


class TestTwapStateEField115(unittest.TestCase):
    def test_manifest_and_offline_lockfile(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-twap-state-e-field/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'objects.py', 'offline.log', 'records.json', 'register.py', 'targets.json', 'verify.py', 'windows.json'])
        rows = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(rows), 8)
        for row in rows:
            digest, rel = row.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_windows_match_records(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        wins = json.loads((PACKET / "windows.json").read_text())["windows"]
        self.assertEqual([(r["id"], r["start"], r["end"]) for r in recs], [(w["id"], w["start"], w["end"]) for w in wins])
        self.assertTrue(all(w["component"] == "foundation" and w["dependency"] == "vendored-crates" for w in wins))

    def test_verify_self_test(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertIn("PASS windows=1 bytes=256 raw_equal=244 differences_outside_relocations=0 literals_equal=0 callees_equal=0", res.stdout)
        self.assertIn("controls rejected=5/5", res.stdout)


if __name__ == "__main__":
    unittest.main()
