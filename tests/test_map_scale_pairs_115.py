"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class MapScalePairs(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-map-scale-pairs"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x301d610 0x658558 3 32',
            b'0x3021170 0x6589d4 3 32',
            b'0x300b6d0 0x656ae0 3 152',
            b'0x301e4a0 0x658670 3 152',
            b'registered 4 1084 983 972',
        ])
