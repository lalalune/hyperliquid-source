"""Check both tag guards and disjoint tree helpers."""
from pathlib import Path
import subprocess
import sys
import unittest


class NestedOption(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-nested-option"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x2c8c520 0x2444fa0 [4]",
            b"0x5628210 0x51e06d0 [4]",
            b"registered 2 374 359 358",
        ])
