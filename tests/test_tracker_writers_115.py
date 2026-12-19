"""Check both open order tracker fields and sequence calls."""
from pathlib import Path
import subprocess
import sys
import unittest


class TrackerWriters(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-006-i3915-tracker-writers"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x2d172c0 0x22137b0 [121]",
            b"0x517e770 0x527fcf0 [121]",
            b"registered 2 444 408 404",
        ])
