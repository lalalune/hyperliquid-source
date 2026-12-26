"""Reproduce the relative-name join from the node #115 static capture."""
from pathlib import Path
import subprocess
import sys
import unittest


class DebugJoin(unittest.TestCase):
    def test_relative_name(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-node115-part-foundation-20-proof"
        log = subprocess.check_output([sys.executable, "-B", str(packet / "join.py")], cwd=root)
        self.assertEqual(log, (packet / "join.log").read_bytes())
        self.assertEqual(log.count(b"rejected 0x"), 7)
