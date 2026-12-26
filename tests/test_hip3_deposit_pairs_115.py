"""Bind the HIP-3 JSON and MessagePack deposit row projections."""
from pathlib import Path
import subprocess
import sys
import unittest


class DepositPairs(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-node115-hip3-deposit-pretty"
        result = subprocess.check_output([sys.executable, "-B", str(packet / "pairs.py")], cwd=root)
        self.assertEqual(result, (packet / "pairs.log").read_bytes())
        self.assertIn(b"fixture 3 255 bytes 120\n", result)
        self.assertEqual(result.count(b"fixture "), 6)
        self.assertEqual(result.count(b"rejected "), 12)
