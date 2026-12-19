"""Check both inner Vec release paths and the unwind helper."""
from pathlib import Path
import subprocess
import sys
import unittest


class DequePair16(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-deque-pair16"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x5b8a0c0 32 16 [568, 684]",
            b"registered 1 724 702 696",
        ])
