"""Check the six book user rejection paths."""
from pathlib import Path
import subprocess
import sys
import unittest


class BookStateU8(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-008-i3915-book-state-u8"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x23fae40 0x1817a50 0x642e6b8 0x2420530',
            b'0x23faee0 0x181e8a0 0x642e598 0x2420530',
            b'0x38d0400 0x2fa3ca0 0x646b4f0 0x38db6e0',
            b'0x38d04a0 0x2fa48f0 0x646cb30 0x38db6e0',
            b'0x5918360 0x47f2f40 0x64b4cf0 0x5942010',
            b'0x59182c0 0x47fb780 0x64b3bb0 0x5942010',
            b'registered 6 936 824 816',
        ])
