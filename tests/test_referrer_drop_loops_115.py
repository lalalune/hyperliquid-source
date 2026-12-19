"""Verify the six loop steps and the independent cleanup call."""
from pathlib import Path
import subprocess
import sys
import unittest


class ReferrerDropLoops(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-referrer-drop-loops"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x4535f30 3 104",
            b"0x3d950f0 2 104",
            b"0x3d5b5c0 1 104",
            b"registered 3 561 525 525",
        ])
