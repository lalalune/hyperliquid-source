"""Check parent keys, entry calls and row scales."""
from pathlib import Path
import subprocess
import sys
import unittest


class OrderPretty(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-006-i3915-order-pretty"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x44855a0 user_to_data 0x466c4b0 [95]",
            b"0x434e0d0 user_trackers 0x465fe10 [95]",
            b"registered 2 1036 956 948",
        ])
