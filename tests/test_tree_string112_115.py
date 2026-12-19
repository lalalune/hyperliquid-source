"""Check the caller, cleanup and layout control."""
from pathlib import Path
import subprocess
import sys
import unittest


class TreeString112(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-tree-string112"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x51586d0 0x4f3afe0 [194]",
            b"registered 1 416 383 380",
        ])
