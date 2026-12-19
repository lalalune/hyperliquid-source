"""Check the 56-byte alignment experiment."""
from pathlib import Path
import subprocess
import sys
import unittest


class RingAlignment(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-ring-alignment"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"alignment 2 differences [312, 750]",
            b"alignment 8 differences [312, 750]",
            b"caller 0x23a61c0 call 0x23a61ec collector 0x237dab0",
            b"registered 1 797 777 777",
        ])
