"""Distinguish two unwind targets for equal map entry strides."""
from pathlib import Path
import subprocess
import sys
import unittest


class DualRows(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-dual-row112"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x5b4b5d0 0x5b17f80 [185] [90]",
            b"0x5b4fdb0 0x5b17080 [185] [90]",
            b"registered 2 616 582 576",
        ])
