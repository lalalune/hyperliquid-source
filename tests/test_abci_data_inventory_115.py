"""RE-009 #3923: the abci data inventory tables recompute from the capture and the inventory v2 input."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-data-inventory"


class AbciDataInventory115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'coverage.py', 'coverage.tsv', 'data.py', 'data.tsv', 'locations.py', 'offline.log', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_data_tables(self):
        done = subprocess.run([sys.executable, str(PACKET / "data.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        log = (PACKET / "offline.log").read_text()
        self.assertIn(done.stdout, log)

    def test_coverage_rows(self):
        done = subprocess.run([sys.executable, str(PACKET / "coverage.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("addresses 3302", done.stdout)


if __name__ == "__main__":
    unittest.main()
