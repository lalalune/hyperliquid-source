"""Rebuild both row widths and check all three slice edges."""
from pathlib import Path
import subprocess
import sys
import unittest


class OwnedMapRow88(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-owned-map-row88"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x2cf8f20 0x24abca0 stride changes [99, 130, 192]",
            b"0x3bca9b0 0x452d3a0 stride changes [99, 130, 192]",
            b"registered 2 436 375 372",
        ])
