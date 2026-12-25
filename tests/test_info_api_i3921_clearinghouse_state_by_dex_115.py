"""Recorded comparison for the node 115 clearinghouseState reader 0x297bb50."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from info_api_query_windows import query_window  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-i3921-clearinghouse-state-by-dex"


class ClearinghouseStateByDexTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("8 negative controls rejected", run.stdout)
        self.assertIn("PASS: 1 FDEs, 351 B compared, 328 raw-equal, 24 relocation bytes", run.stdout)
        self.assertIn("symbol 0x2b91f90 .text._ZN5state5reply", run.stdout)

    def test_registered_window(self):
        query_window(PACKET, 0x297BB50, 0x297BCAF)


if __name__ == "__main__":
    unittest.main()
