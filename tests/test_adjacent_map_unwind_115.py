"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class AdjacentMapUnwind(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-adjacent-map-unwind"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2301c00 0x244be40 0x2447f90 0x22f98a0 PairA 21',
            b'0x594bc90 0x51e48d0 0x51dc470 0x59453e0 PairA 3',
            b'0x23119a0 0x2450bb0 0x244c5a0 0x22fcd10 PairB 20',
            b'0x5957790 0x51e0e30 0x51e3a10 0x5947420 PairB 5',
            b'0x2306190 0x2448aa0 0x2448aa0 0x22fdc10 PairC 4',
            b'registered 5 1810 1684 1670',
        ])
