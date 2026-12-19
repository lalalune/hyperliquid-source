"""Check both array iterator range calls and the 152-byte negative control."""
from pathlib import Path
import subprocess
import sys
import unittest


class PartialRange(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-partial168"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"168 vs 152 [31, 57, 88]",
            b"two ranges 0x296de00 two destructor calls 0x243aa10",
            b"registered 1 119 105 103",
        ])
