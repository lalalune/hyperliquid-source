"""Checks for RE-002-node115-action-dispatch-data-closure."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-002-node115-action-dispatch-data-closure"


class ActionDispatchDataClosureTest(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'data.py', 'jumptables.py', 'datacmp.py', 'projection.tsv', 'data-projection.tsv', 'data-refs.tsv', 'data-summary.json', 'jump-tables.tsv', 'data-compared.tsv', 'offline.log', '../../../tests/test_action_dispatch_data_closure_115.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_fresh_run_equals_committed(self):
        out = subprocess.run([sys.executable, str(PACKET / "data.py")], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("data.py: OK", out.stdout)

    def test_summary(self):
        s = json.loads((PACKET / "data-summary.json").read_text())
        self.assertEqual((s["windows"], s["objects"], s["object_bytes"]), (699, 147, 8153))
        self.assertEqual((s["exclusive_bytes"], s["exclusive_equal_bytes"]), (4386, 0))

    def test_jump_tables(self):
        out = subprocess.run([sys.executable, str(PACKET / "jumptables.py")], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("all cells equal: 28 bytes 5592", out.stdout)
        self.assertIn("compared but different: 0", out.stdout)

    def test_other_data(self):
        out = subprocess.run([sys.executable, str(PACKET / "datacmp.py")], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("exclusive non-jump-table objects 34 bytes 694 equal compiled bytes: 34 bytes 694", out.stdout)
        self.assertIn("kept but different: 0", out.stdout)


if __name__ == "__main__":
    unittest.main()
