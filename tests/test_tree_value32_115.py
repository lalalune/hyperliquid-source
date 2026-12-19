"""Check five node layouts across both B-tree key paths and both borrow modes."""
from pathlib import Path
import subprocess
import sys
import unittest


class TreeValue(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-tree-value32"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0 0x1d66a60 0 186 192",
            b"1 0x1d65bc0 0 274 280",
            b"4 0x35bf930 352 538 544",
            b"5 0x1d665c0 0 626 632",
            b"7 0x35bf030 0 802 808",
            b"local jumps 21",
            b"registered 1 338 338 338",
        ])
