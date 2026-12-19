"""Check all six calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class SlabRow272(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-slab-row272"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x3014cc0 0x6578a8 6 [53, 54]",
            b"registered 1 263 248 247",
        ])
