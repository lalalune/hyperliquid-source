"""Check all four calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class SeqMap64Error(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-seqmap64-error"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x3010df0 0x657234 4 [62, 63]",
            b"registered 1 332 293 292",
        ])
