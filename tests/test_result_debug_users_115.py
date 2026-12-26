"""Replay the node #115 end-height diagnostic and element dispatch."""
from pathlib import Path
import subprocess
import sys
import unittest


class ResultDebugUsers(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-node115-result-debug-lists"
        result = subprocess.check_output([sys.executable, "-B", str(packet / "users.py")], cwd=root)
        self.assertEqual(result, (packet / "users.log").read_bytes())
        self.assertIn(b"RELATIVE 0x64a1908 0x5a2e420 ", result)
        self.assertIn(b"63 patterns, 6 diagnostics, row counts 0 1 2 3 4 5\n", result)
        self.assertEqual(result.count(b"rejected "), 9)
