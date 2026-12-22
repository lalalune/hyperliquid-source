"""Check all eight calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class BucketReceiver(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-bucket-receiver"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x301e170 0x658600 4 56 [64, 65]',
            b'0x3013710 0x65765c 4 152 [64, 65]',
            b'registered 2 806 702 694',
        ])
