import csv
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-action-wire-owned-inventory"


class OwnedInventory(unittest.TestCase):
    def test_rebuild_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "inventory.py"), "--self-test"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout.count("rejected"), 4)

    def test_total_is_not_claimed_while_rows_are_undecided(self):
        classes = json.loads((PACKET / "records.json").read_text())["classes"]
        rows = []
        for name in ("inventory.tsv", "candidates.tsv"):
            with (PACKET / name).open() as handle:
                rows += csv.DictReader(handle, delimiter="\t")
        self.assertEqual(len(rows), sum(c["functions"] for c in classes.values()))
        progress = json.loads((ROOT / "research/progress.json").read_text())["components"]["action-wire"]
        if any(name in classes for name in ("caller-only", "lead", "mixed-source")):
            self.assertIsNone(progress["total_function_windows"])
            self.assertFalse(progress["gates"]["identity"])

    def test_payload_field_visitors_moved(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "payload_moves.py"), "--self-test"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout[-2000:] + run.stderr)
        self.assertIn("payload moves 172 table matches registry carries 172", run.stdout)


if __name__ == "__main__":
    unittest.main()
