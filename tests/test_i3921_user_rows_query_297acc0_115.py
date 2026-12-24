"""Recorded comparison for the node 115 subAccounts reader 0x297acc0 (relocation-qualified match)."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-i3921-user-rows-query-297acc0"


class UserRowsQueryTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("8 negative controls rejected", run.stdout)
        self.assertIn("PASS: 2 FDEs, 905 B compared, 846 raw-equal, 60 relocation bytes, 0 other differences", run.stdout)
        self.assertNotIn("unmatched", run.stdout)
        self.assertIn("symbol 0x234e4a0 ", run.stdout)
        self.assertIn("0x2cfa630..0x2cfa7f2 450 B, 415 raw-equal, 36 relocation bytes, _ZN5state11sub_account17h", run.stdout)
        self.assertIn("symbol 0x2b91f90 ", run.stdout)
        self.assertIn("symbol 0x296a390 ", run.stdout)

    def test_registered_row_builder(self):
        rows = [r for r in load_registry(ROOT)["windows"] if r.get("target") == "node115"
                and r["start"] < 0x2CFA7F2 and r["end"] > 0x2CFA630]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (0x2CFA630, 0x2CFA7F2, "info-api"))
        self.assertEqual(rows[0]["source"]["offset"], 455)
        self.assertEqual(rows[0]["evidence"], str((PACKET / "records.json").relative_to(ROOT)))

    def test_registered_window(self):
        rows = [r for r in load_registry(ROOT)["windows"] if r.get("target") == "node115"
                and r["start"] < 0x297AE87 and r["end"] > 0x297ACC0]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (0x297ACC0, 0x297AE87, "info-api"))
        self.assertNotIn("unmatched", rows[0]["label"])
        self.assertEqual(rows[0]["evidence"], str((PACKET / "records.json").relative_to(ROOT)))


if __name__ == "__main__":
    unittest.main()
