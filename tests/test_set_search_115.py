"""Separate zero-sized from eight-byte B-tree values without assuming borrow mode."""
from pathlib import Path
import subprocess
import sys
import unittest


class SetSearch(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-004-i3908-set-search"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"5Immut 338 u64 control [33, 34, 177, 178, 196, 197, 301, 302]",
            b"3Mut 338 u64 control [33, 34, 177, 178, 196, 197, 301, 302]",
            b"local jumps 21",
            b"registered 1 338 338 338",
        ])
