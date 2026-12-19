"""Check the nine-byte timestamp key, caller load and both MessagePack writers."""
from pathlib import Path
import subprocess
import sys
import unittest


class TimestampField(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-002-i3929-timestamp-field"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"timestamp at 0x5f15cf vs time at +41",
            b"call 0x25ddcd0 value +120",
            b"registered 1 145 133 133",
        ])
