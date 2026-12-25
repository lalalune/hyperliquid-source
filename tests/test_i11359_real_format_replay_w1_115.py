import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-009-i11359-real-format-replay-w1"


class TestI11359RealFormatReplayW1(unittest.TestCase):
    def test_verify_and_self_test(self):
        res = subprocess.run(
            [sys.executable, str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("59/59 Exchange, 16/16 Locus, 11/11 negative controls", res.stdout)


if __name__ == "__main__":
    unittest.main()
