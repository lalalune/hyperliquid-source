"""Check eight caller sites and the 312-byte row control."""
from pathlib import Path
import subprocess
import sys
import unittest


class Row304(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-row304"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x2ded080 sites 4 deque 0x2501c10 tree 0x2481cc0 312-byte control [173, 280]",
            b"0x2df37a0 sites 4 deque 0x24fd190 tree 0x247fd40 312-byte control [173, 280]",
            b"registered 2 600 548 544",
        ])
