import csv
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-owned-inventory"


class OwnedInventory(unittest.TestCase):
    def test_rebuild_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "inventory.py"), "--self-test"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout.count("rejected"), 13)

    def test_total_follows_the_counting_rule(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "total.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("control foreign caller rejected", run.stdout)
        total = json.loads((PACKET / "summary.json").read_text())["total_function_windows"]
        progress = json.loads((ROOT / "research/progress.json").read_text())["components"]["consensus"]
        self.assertEqual(progress["total_function_windows"], total["functions"])
        self.assertEqual(progress["raw_equal_bodies"], total["raw_equal"])
        self.assertEqual(progress["normalized_only_bodies"], total["normalized_only"])
        self.assertFalse(progress["gates"]["identity"])

    def test_snapshot_rows_match_classes(self):
        classes = json.loads((PACKET / "records.json").read_text())["classes"]
        rows = []
        for name in ("inventory.tsv", "candidates.tsv"):
            with (PACKET / name).open() as handle:
                rows += csv.DictReader(handle, delimiter="\t")
        self.assertEqual(len(rows), sum(c["functions"] for c in classes.values()))


if __name__ == "__main__":
    unittest.main()
