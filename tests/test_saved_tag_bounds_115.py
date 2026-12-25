"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class SavedTagBounds(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-saved-tag-bounds"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x1c5cfb0 0x282b3d0 0x1c56b50 272 134',
            b'0x34abea0 0x3d63e10 0x34a63a0 272 134',
            b'0x4c325d0 0x59d1f30 0x4c2c400 272 134',
            b'0x1c57de0 0x2824fc0 0x1c5b680 208 2',
            b'0x34a74b0 0x3d62400 0x34aa630 208 2',
            b'0x4c2d500 0x59d4c30 0x4c30c00 208 2',
            b'registered 6 510 408 390',
        ])
