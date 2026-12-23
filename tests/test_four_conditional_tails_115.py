"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class FourConditionalTails(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-four-conditional-tails"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x174db80 2 0x174d640 0x174f040',
            b'0x2c924d0 1 0x2c8ad10 0x2ca2bc0',
            b'registered 2 38 25 22',
        ])
