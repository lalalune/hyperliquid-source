"""Check the parent sites, all destinations and the negative control."""
from pathlib import Path
import subprocess
import sys
import unittest


class KtmBorrowed(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-009-i3923-ktm-borrowed"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x3673160 0x4164dc0 0x4229ed0 [116, 117]",
            b"0x5a03630 0x528e010 0x5617020 [116, 117]",
            b"registered 2 1578 1485 1474",
        ])
