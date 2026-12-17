"""MIT. Static check of RE-006-node115-level-map-l1map (committed probe bodies vs node #115)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-node115-level-map-l1map"


class LevelMapL1Map(unittest.TestCase):
    def test_check_passes(self):
        r = subprocess.run([sys.executable, str(PKT / "check.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_recorded_distances(self):
        rows = {r["target"]: r for r in json.loads((PKT / "records.json").read_text())["rows"]}
        self.assertEqual(rows["0x4dc42f0"]["structural_diff_lines"], 13)
        self.assertEqual(rows["0x4da5f90"]["structural_diff_lines"], 36)

    def test_variant_distances(self):
        rows = {r["target"]: r for r in json.loads((PKT / "records-variant.json").read_text())["rows"]}
        self.assertEqual(rows["0x4dc42f0"]["structural_diff_lines"], 8)
        self.assertEqual(rows["0x4dc42f0"]["exact_normalized_diff_lines"], 58)
        self.assertEqual(rows["0x4da5f90"]["structural_diff_lines"], 84)


if __name__ == "__main__":
    unittest.main()
