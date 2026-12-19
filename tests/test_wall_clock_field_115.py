"""Check the ABCI wall clock field and the shorter key control."""
from pathlib import Path
import subprocess
import sys
import unittest


class WallClockField(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-009-i3923-wall-clock-field"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"control 14 vs 15 at +26",
            b"registered 1 114 104 102",
        ])
