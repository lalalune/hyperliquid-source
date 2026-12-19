"""Replay the pair including the three negative controls per site."""
from pathlib import Path
import subprocess
import sys
import unittest


class QueryCleanupPair(unittest.TestCase):
    def test_pair(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-query-cleanup-pair"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [b"0x2abc040 0x2aeaa3b 0x200 93 93",
                                            b"0x2c9fc60 0x2cb611b 0x2a0 93 93"])
