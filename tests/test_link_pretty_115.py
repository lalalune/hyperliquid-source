"""Check parent keys, entry calls and row scales."""
from pathlib import Path
import subprocess
import sys
import unittest


class LinkPretty(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-008-i3928-link-pretty"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x5363c20 user_to_staking_link2 0x50830b0 [95]",
            b"registered 1 518 478 474",
        ])
