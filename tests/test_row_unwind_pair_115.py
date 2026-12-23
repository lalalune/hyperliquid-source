"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class RowUnwindPair(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-row-unwind-pair"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x1d9c060 0x1e3d700 [535, 550] 328 0x2309b80',
            b'0x1da6e30 0x1de8cc0 [995, 1046] 352 0x23001a0',
            b'registered 2 444 395 388',
        ])
