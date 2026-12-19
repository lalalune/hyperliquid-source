"""Discriminate two equal-stride rows by five loads on each cleanup path."""
from pathlib import Path
import subprocess
import sys
import unittest


class OffsetEight(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-offset8"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"offset 8 vs 24 [96, 108, 117, 121, 181] [3, 22, 31, 35, 86]",
            b"outer row 56 inner 32 control 16 differences 185 and 90",
            b"row 0x5b09d90 tree 0x51df460",
            b"registered 1 308 291 288",
        ])
