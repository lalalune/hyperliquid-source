"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class Vector56Strides(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-vector56-strides"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2325cc0 0x2445350 0x2304540 32 3',
            b'0x23261c0 0x244ea80 0x23060e0 112 12',
            b'0x23280f0 0x24465c0 0x22fdd80 16 11',
            b'0x2329540 0x244ea80 0x2305590 112 12',
            b'registered 4 1232 1156 1152',
        ])
