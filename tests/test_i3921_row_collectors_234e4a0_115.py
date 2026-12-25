"""Recorded comparison for the node 115 row collectors 0x234e4a0, 0x236be20 and 0x2380f50."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from info_api_query_windows import query_window  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-i3921-row-collectors-234e4a0"


class RowCollectorsTest(unittest.TestCase):
    def test_recorded_bodies_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("8 negative controls rejected", run.stdout)
        self.assertIn("PASS: 3 FDEs, 1012 B compared, 927 raw-equal, 88 relocation bytes, 0 other differences", run.stdout)
        for builder in ("0x2cfa630 _ZN12sub_accounts5build", "0x2cfa800 _ZN13sub_accounts25build", "0x2b80e80 _ZN8dex_rows5build"):
            self.assertIn("symbol " + builder, run.stdout)

    def test_registered_windows(self):
        for start, end in ((0x234E4A0, 0x234E5ED), (0x236BE20, 0x236BF53), (0x2380F50, 0x23810C4)):
            with self.subTest(start=hex(start)):
                query_window(PACKET, start, end)


if __name__ == "__main__":
    unittest.main()
