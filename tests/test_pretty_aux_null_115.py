"""Check the aux key tail and null literal."""
from pathlib import Path
import subprocess
import sys
import unittest


class PrettyAuxNull(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-pretty-aux-null"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5084ac0 aux 0x5670ba0 0x92a5cb',
            b'registered 1 193 172 169',
        ])
