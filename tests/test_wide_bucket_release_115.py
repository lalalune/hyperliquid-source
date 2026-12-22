"""Check all eight calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class WideBucketRelease(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-wide-bucket-release"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x30163f0 0x657b80 4 [58, 59]',
            b'registered 1 262 228 226',
        ])
