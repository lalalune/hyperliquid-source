"""Verify RE-010-node115-agy-wire-delayed-action byte matches, negative controls, and manifest."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agy-wire-delayed-action"


class TestAgyWireDelayedAction115(unittest.TestCase):
    def test_verify_and_negative_controls(self):
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("PASS: 5 functions, 36745 bytes", res.stdout)
        self.assertIn("34229/34229 fixed-equal outside 629 relocations", res.stdout)
        self.assertIn("controls: 34229 fixed-byte flips, 5 reloc-drop, 5 shift-window", res.stdout)

    def test_manifest(self):
        res = subprocess.run(
            ["sha256sum", "-c", "--quiet", "MANIFEST.sha256"],
            cwd=PACKET,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
