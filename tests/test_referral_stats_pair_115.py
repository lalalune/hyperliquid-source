"""Check the three calls and distinguish the stats serializer by its binding."""
from pathlib import Path
import subprocess
import sys
import unittest


class ReferralStatsPair(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-referral-stats-pair"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"pair 0x2292b00 3 5",
            b"registered 1 291 277 271",
        ])
