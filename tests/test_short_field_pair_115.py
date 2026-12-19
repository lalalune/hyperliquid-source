"""Check four tail destinations and reject the swapped key."""
from pathlib import Path
import subprocess
import sys
import unittest


class ShortFieldPair(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-short-field-pair"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x293d490 t 0x25dad80",
            b"0x3d37600 t 0x44983a0",
            b"0x44fa140 c 0x449a870",
            b"0x520c9e0 c 0x5195870",
            b"registered 4 668 625 620",
        ])
