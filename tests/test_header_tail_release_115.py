"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class HeaderTailRelease(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-header-tail-release"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2de6d90 0x2de7700 0x23001a0 1 [0, 1]',
            b'0x57db540 0x57db6f0 0x5b11010 2 [0, 1]',
            b'registered 2 160 138 128',
        ])
