"""Check all six copy widths, parent sites and imported memcpy."""
from pathlib import Path
import subprocess
import sys
import unittest


class WideSeq(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-010-i3919-wide-seq"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x199ce60 [144, 144, 208, 448, 824, 2960]",
            b"0x1ac8460 [296]",
            b"0x32caf70 [144, 144, 208, 448, 824, 2960]",
            b"0x332c430 [296]",
            b"0x49abeb0 [296]",
            b"0x49da420 [144, 144, 208, 448, 824, 2960]",
            b"registered 21 3564 3417 3396",
        ])
