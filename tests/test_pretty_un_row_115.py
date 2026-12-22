"""Check pretty JSON parents and sequence collectors."""
from pathlib import Path
import subprocess
import sys
import unittest


class PrettyUnRow(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-pretty-un-row"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x44d46b0 3 [95, 230]',
            b'registered 1 770 696 690',
        ])
