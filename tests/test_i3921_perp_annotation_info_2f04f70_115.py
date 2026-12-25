"""Recorded comparison for the node 115 perp annotation info view 0x2f04f70."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from info_api_query_windows import query_window  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-i3921-perp-annotation-info-2f04f70"


class PerpAnnotationInfoTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("8 negative controls rejected", run.stdout)
        self.assertIn("PASS: 1 FDEs, 464 B compared, 408 raw-equal, 56 relocation bytes, 0 other differences", run.stdout)
        self.assertIn("symbol 0x2eea710 ", run.stdout)
        self.assertIn("symbol 0x64df480 _rjem_malloc", run.stdout)

    def test_registered_window(self):
        query_window(PACKET, 0x2F04F70, 0x2F05140)


if __name__ == "__main__":
    unittest.main()
