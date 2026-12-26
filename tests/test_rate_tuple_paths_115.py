"""Recheck both rate tuple paths against the pinned static input."""
from pathlib import Path
import subprocess
import sys
import unittest


class RateTuplePaths(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-node115-rate-owned"
        result = subprocess.check_output([sys.executable, "-B", str(packet / "tuple_paths.py")], cwd=root)
        self.assertEqual(result, (packet / "tuple_paths.log").read_bytes())
        self.assertIn(b"excluded on success 0x5288c15", result)
        self.assertIn(b"excluded on success 0x5288d94", result)
        self.assertEqual(result.count(b"rejected "), 10)
