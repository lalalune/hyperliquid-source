"""Verify the shared replacement across both account layouts."""
from pathlib import Path
import subprocess
import sys
import unittest


class RetentionEntryLayouts(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-004-i3908-retention-entry-layouts"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x3ec1906 40 152",
            b"0x3ec1a66 32 112",
            b"0x3ddbc46 32 112",
            b"registered 2 593 551 549",
        ])
