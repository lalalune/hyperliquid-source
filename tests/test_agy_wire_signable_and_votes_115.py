"""Verify RE-010-node115-agy-wire-signable-and-votes byte matches, negative controls, and manifest."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agy-wire-signable-and-votes"


class TestAgyWireSignableAndVotes115(unittest.TestCase):
    def test_verify_and_negative_controls(self):
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("PASS: 3 functions, 3031 bytes", res.stdout)
        self.assertIn("2823/2823 fixed-equal outside 52 relocations", res.stdout)
        self.assertIn("controls: 2823 fixed-byte flips, 3 reloc-drop, 3 shift-window", res.stdout)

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
