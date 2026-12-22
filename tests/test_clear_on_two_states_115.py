"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class ClearOnTwoStates(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-clear-on-two-states"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2ac08b0 1 0x2ac2bf0 0x2ac67f0 0x64e7250 0x63f0a50 0x63f0a50',
            b'0x2ca4540 1 0x2ca66b0 0x2ca8ff0 0x64e7250 0x63f0a50 0x63f0a50',
            b'registered 2 196 164 156',
        ])
