"""Check both one-byte BookFlags keys and a three-byte length control."""
from pathlib import Path
import subprocess
import sys
import unittest


class BookFlagsField(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-009-i3923-one-byte-f64"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x3699dac p 0x79c5d4 0x130",
            b"0x3699dd4 n 0x79c5d5 0x138",
            b"one vs three bytes at +18",
            b"registered 1 95 86 83",
        ])
