"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class ThreeCursorTransfers(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-three-cursor-transfers"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x4514e70 9 0x2f404c0',
            b'0x4d440e0 9 0x4793580',
            b'0x22a76c0 9 0x17bb490',
            b'registered 3 15 3 3',
        ])
