"""Check MessagePack presence and nil paths."""
from pathlib import Path
import subprocess
import sys
import unittest


class RmpOptionPaths(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-rmp-option-paths"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x260dd10 0x25dbb90 P 0x25e9f10',
            b'0x44fc950 0x4499aa0 P 0x3d51450',
            b'0x520c580 0x5194630 P 0x57cfd20',
            b'0x260f310 0x25dca10 b 0x2d44520',
            b'registered 4 1225 1166 1161',
        ])
