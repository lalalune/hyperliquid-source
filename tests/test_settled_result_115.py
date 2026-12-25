"""Check the outcome result and its parent."""
from pathlib import Path
import subprocess
import sys
import unittest


class SettledResult(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-settled-result"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x1898120 four calls 192-byte buckets 248 mutations',
        ])
