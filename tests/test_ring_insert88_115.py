"""Check growth, wrap copy, panic metadata and cleanup."""
from pathlib import Path
import subprocess
import sys
import unittest


class RingWide(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-ring-insert88"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x24bc590 0x24dd6d0 0x24ab500",
            b"0x454df90 0x457a110 0x452cbc0",
            b"0x57ee210 0x58135b0 0x57d8230",
            b"registered 3 936 839 828",
        ])
