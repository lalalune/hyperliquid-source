"""Static replay of the JSON integer vote visitors and linked key reader."""
from pathlib import Path
import subprocess
import sys
import unittest


class VoteKeyPaths(unittest.TestCase):
    def test_reader_and_both_callers(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-node115-foundation-json-integer-votes"
        actual = subprocess.check_output(
            [sys.executable, "-B", str(packet / "key_paths.py")], cwd=root
        )
        self.assertEqual(actual, (packet / "key_paths.log").read_bytes())
        self.assertEqual(actual.count(b"rejected bit 0 flip at "), 7)
