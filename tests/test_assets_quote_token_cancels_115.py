"""RE-004 #3908: the order cancels of disableQuoteToken and freezeUser, from #115 bytes."""
from __future__ import annotations

import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-quote-token-cancels"


class QuoteTokenCancels115(unittest.TestCase):
    def test_runs_controls_and_manifest(self):
        done = subprocess.run([sys.executable, "-B", PKT / "verify.py"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("48 runs match target.txt", done.stdout)


if __name__ == "__main__":
    unittest.main()
