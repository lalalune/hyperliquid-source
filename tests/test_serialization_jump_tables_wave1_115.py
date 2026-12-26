import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-jump-tables-wave1"


class SerializationJumpTablesWave1115Tests(unittest.TestCase):
    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in lines if line.strip()}, {'README.md', 'offline.log', 'records.json', 'verify.py'})
        for line in lines:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_tables_equal_their_rebuilds(self):
        result = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout[-2000:] + result.stderr[-2000:])
        out = result.stdout
        self.assertIn("0x2cd6aa0 enum6_ordered          table 0x60be4c:  6 entries equal "
                      "(107 326 61 61 61 61)", out)
        self.assertIn("windows 6, jump tables 6, entries 47 equal; bodies equal outside relocation fields", out)
        self.assertIn("PASS, 4 of 4 corrupted controls rejected", out)


if __name__ == "__main__":
    unittest.main()
