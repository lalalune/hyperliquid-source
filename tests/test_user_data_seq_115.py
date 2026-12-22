"""Check pretty JSON parents and sequence collectors."""
from pathlib import Path
import subprocess
import sys
import unittest


class UserDataSeq(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-user-data-seq"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2d17060 0x282d370 0x25703f0 [95]',
            b'0x517e510 0x5b66240 0x505b940 [95]',
            b'registered 2 1214 1091 1086',
        ])
