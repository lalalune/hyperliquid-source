"""Check the UserState reader and its parent."""
from pathlib import Path
import subprocess
import sys
import unittest


class UserStateReader(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-user-state-reader"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x47d4cd0 UserState onvl 19 operands 647 mutations',
        ])
