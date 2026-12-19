"""Check the caller, cleanup and layout control."""
from pathlib import Path
import subprocess
import sys
import unittest


class DedupRow72(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-dedup72"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x34ac270 0x34a8aa0 [13, 22, 57, 66, 70, 121]",
            b"registered 2 415 386 383",
        ])
