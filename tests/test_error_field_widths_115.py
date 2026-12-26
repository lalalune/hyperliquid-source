"""Replay fixed-width consensus error fields without executing the node."""
from pathlib import Path
import subprocess
import sys
import unittest


class ErrorFieldWidths(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-node115-consensus-error-fields"
        result = subprocess.check_output([sys.executable, "-B", str(packet / "widths.py")], cwd=root)
        self.assertEqual(result, (packet / "widths.log").read_bytes())
        self.assertEqual(result.count(b"SignerNotValidator +1 20 42\n"), 2)
        self.assertEqual(result.count(b" +1 32 66\n"), 14)
        self.assertEqual(result.count(b"rejected "), 14)
