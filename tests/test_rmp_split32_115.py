"""Check the 48-byte stride, field offsets and tuple calls."""
from pathlib import Path
import subprocess
import sys
import unittest


class RmpSplit(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-rmp-split32"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"variants 2",
            b"0x52d9e60 [488, 504]",
            b"registered 1 1629 1552 1541",
        ])
