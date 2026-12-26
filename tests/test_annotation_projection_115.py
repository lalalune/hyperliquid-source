"""Check the node #115 annotation projection and its two tuple call sites."""
from pathlib import Path
import subprocess
import sys
import unittest


class AnnotationProjection(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-node115-residual-annotation-map"
        result = subprocess.check_output([sys.executable, "-B", str(packet / "projection.py")], cwd=root)
        self.assertEqual(result, (packet / "projection.log").read_bytes())
        self.assertIn(b"index 10 deque 1200 1208 node 1320 1120\n", result)
        self.assertIn(b"presence masks 32\n", result)
        self.assertEqual(result.count(b"rejected "), 12)
