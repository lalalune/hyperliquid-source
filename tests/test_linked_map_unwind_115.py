"""Check all eight calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class LinkedMapUnwind(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-linked-map-unwind"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x3004c90 0x656194 8 [64, 65]',
            b'registered 1 415 364 359',
        ])
