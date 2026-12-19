"""Follow three caller triples to their corresponding slice and row cleanup paths."""
from pathlib import Path
import subprocess
import sys
import unittest


class SliceRows(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-slice40"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x2c8e550 (107, 118, 184) 0x24abed0 0x24ab870 0x2445350",
            b"0x3d89280 (85, 96, 162) 0x452d790 0x452ce80 0x3905690",
            b"0x5629de0 (107, 118, 184) 0x57d9370 0x57d8590 0x51dcbd0",
            b"registered 3 924 867 864",
        ])
