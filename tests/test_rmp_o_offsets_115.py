"""Check the MessagePack parent loads and integer delegates."""
from pathlib import Path
import subprocess
import sys
import unittest


class RmpOOffsets(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-rmp-o-offsets"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x260e390 0x25dbb90 240 0x25e9f10',
            b'0x2ce87b0 0x2bbe3a0 16 0x25e9f10',
            b'0x37bcc50 0x369e0d0 16 0x3d51450',
            b'0x44f69e0 0x4499aa0 240 0x3d51450',
            b'0x520cc50 0x5194630 240 0x57cfd20',
            b'0x5aafa90 0x5a09530 16 0x57cfd20',
            b'registered 6 1344 1278 1272',
        ])
