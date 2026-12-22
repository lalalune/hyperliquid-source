"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class OffsetMapTags(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-offset-map-tags"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x301fd60 0x6588a0 3 96',
            b'0x3021c00 0x658ad0 3 96',
            b'0x3023d50 0x658ec0 3 96',
            b'0x3022da0 0x658d00 3 96',
            b'registered 4 1091 991 979',
        ])
