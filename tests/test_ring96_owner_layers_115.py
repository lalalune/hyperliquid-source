"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class Ring96OwnerLayers(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-ring96-owner-layers"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2326c10 0x2448aa0 0x2300c50 Large 3',
            b'0x5945290 0x51dda90 0x59593b0 drop_in_placeS 3',
            b'0x22fcb30 0x2448aa0 0x2313be0 3Vec 1',
            b'registered 3 1076 1015 1008',
        ])
