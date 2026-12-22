"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class SharedRingHelpers(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-shared-ring-helpers"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x301d8b0 0x658590 3 64',
            b'0x30209e0 0x658948 3 64',
            b'0x301ec90 0x65876c 6 64',
            b'0x3022080 0x658b5c 3 64',
            b'0x301f4e0 0x65884c 3 64',
            b'0x3022840 0x658c58 3 64',
            b'registered 6 1638 1488 1470',
        ])
