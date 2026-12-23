"""Check the fee row date entry and width control."""
from pathlib import Path
import subprocess
import sys
import unittest


class FeeDateEntry(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-fee-date-entry"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x4666800 0x3c1ca20 0x46f3a10 [62]',
            b'registered 1 228 202 200',
        ])
