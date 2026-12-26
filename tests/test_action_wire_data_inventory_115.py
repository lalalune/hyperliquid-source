"""RE-010 #3912: the action-wire data inventory tables recompute from the capture and the frozen function list."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-action-wire-data-inventory"


class ActionWireDataInventory115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'data.py', 'coverage.py', 'locations.py', 'functions.tsv', 'data.tsv', 'coverage.tsv', 'records.json', 'offline.log'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_data_tables(self):
        done = subprocess.run([sys.executable, str(PACKET / "data.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        log = (PACKET / "offline.log").read_text()
        log_lines = log.splitlines()
        out_lines = done.stdout.splitlines()
        self.assertTrue(out_lines)
        self.assertTrue(any(log_lines[i:i + len(out_lines)] == out_lines for i in range(len(log_lines) - len(out_lines) + 1)))

    def test_coverage_rows(self):
        done = subprocess.run([sys.executable, str(PACKET / "coverage.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("addresses 7181", done.stdout)


if __name__ == "__main__":
    unittest.main()
