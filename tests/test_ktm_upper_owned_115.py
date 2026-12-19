"""Check the parent sites, all destinations and the negative control."""
from pathlib import Path
import subprocess
import sys
import unittest


class KtmUpperOwned(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-009-i3923-ktm-upper-owned"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x5a02f70 v m b [71, 72]",
            b"registered 1 930 886 886",
        ])
