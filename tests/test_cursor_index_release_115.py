"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class CursorIndexRelease(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-cursor-index-release"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2434bc0 1 0x2445700 0x64e5b80 0x2445700 0x2cdacc0 0x64e5b80 0x63f0a50 0x64df4c0',
            b'registered 1 152 127 124',
        ])
