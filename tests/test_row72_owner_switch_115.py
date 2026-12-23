"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class Row72OwnerSwitch(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-row72-owner-switch"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x3d62670 0x39077c0 0x3d54a20 6Cursor 4',
            b'0x3d87060 0x39077c0 0x3d846c0 3Vec 3',
            b'registered 2 921 857 857',
        ])
