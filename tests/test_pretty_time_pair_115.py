"""Check pretty JSON parents and timestamp placements."""
from pathlib import Path
import subprocess
import sys
import unittest


class PrettyTimePair(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-pretty-time-pair"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x1509140 0x159acd0 Until [98, 121, 223]',
            b'0x1509820 0x159b130 Seen [98, 143, 166]',
            b'registered 2 1394 1252 1246',
        ])
