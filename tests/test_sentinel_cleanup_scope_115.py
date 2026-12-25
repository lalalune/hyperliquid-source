"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class SentinelCleanupScope(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-sentinel-cleanup-scope"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x230ca00 0x2313280 0x22fdb10 2',
            b'0x44df440 0x44e0cd0 0x44e3970 1',
            b'registered 2 145 115 105',
        ])
