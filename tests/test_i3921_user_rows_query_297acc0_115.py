"""Recorded comparison for the node 115 subAccounts reader 0x297acc0 (relocation-qualified match)."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from info_api_query_windows import query_window  # noqa: E402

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
        original = query_window(PACKET, 0x2CFA630, 0x2CFA7F2)
        self.assertEqual(original["source"]["offset"], 455)

    def test_registered_window(self):
        original = query_window(PACKET, 0x297ACC0, 0x297AE87)
        self.assertNotIn("unmatched", original["label"])


if __name__ == "__main__":
    unittest.main()
