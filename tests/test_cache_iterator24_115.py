"""Check cache iterator cleanup and a wider control against the registered sibling."""
from pathlib import Path
import subprocess
import sys
import unittest


class CacheIterator(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-cache-iterator24"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"collector 0x5b99ed2 slice 0x57d76b0",
            b"24 vs 40 [78, 117, 186]",
            b"registered 1 212 188 184",
        ])
