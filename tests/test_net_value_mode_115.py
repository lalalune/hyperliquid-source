"""Check the mode and five immediate result uses at seventeen sites."""
from pathlib import Path
import subprocess
import sys
import unittest


class NetValueMode(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-007-i3916-net-value-mode"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"slot 0x64e7178 callers 12 sites 17 mode 4",
            b"uses [4, 3, 3, 5, 2]",
            b"registered 1 610 495 490",
        ])
