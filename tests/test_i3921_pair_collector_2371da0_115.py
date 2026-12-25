"""Recorded comparison for the node 115 pair collector 0x2371da0 (relocation-qualified match)."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from info_api_query_windows import query_window  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-i3921-pair-collector-2371da0"


class PairCollectorTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("8 negative controls rejected", run.stdout)
        self.assertIn("PASS: 1 FDEs, 684 B compared, 622 raw-equal, 64 relocation bytes, 0 other differences", run.stdout)
        for callee in ("0x22fe8a0", "0x2301fb0", "0x231e050", "0x2c80a40"):
            self.assertIn("symbol %s " % callee, run.stdout)

    def test_registered_window(self):
        query_window(PACKET, 0x2371DA0, 0x237204C)


if __name__ == "__main__":
    unittest.main()
