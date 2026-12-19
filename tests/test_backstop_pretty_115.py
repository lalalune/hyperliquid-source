"""Check parent keys, entry calls and row scales."""
from pathlib import Path
import subprocess
import sys
import unittest


class BackstopPretty(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-007-i3920-backstop-pretty"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x433ceb0 user_to_deposit 0x46557e0 [95]",
            b"registered 1 518 479 474",
        ])
