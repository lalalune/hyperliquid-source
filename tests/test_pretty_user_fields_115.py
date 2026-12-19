"""Verify both field literals and reject reversed lengths."""
from pathlib import Path
import subprocess
import sys
import unittest


class PrettyUserFields(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-pretty-user-fields"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"spot_dusting_opted_out_users 28 0x5c8",
            b"non_circulating_users 21 0x100",
            b"registered 2 402 344 338",
        ])
