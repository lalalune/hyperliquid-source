"""Offline archive and LSDA replay. No Rust compiler required."""
from pathlib import Path
import subprocess
import sys
import unittest


class VoteDropPair(unittest.TestCase):
    def test_archives_and_pads(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-node115-foundation-json-destination-vote-pair"
        log = subprocess.check_output([sys.executable, "-B", str(packet / "pair.py")], cwd=root)
        self.assertEqual(log, (packet / "pair.log").read_bytes())
        self.assertEqual(log.count(b"rejected 0x"), 8)
        self.assertEqual(log.count(b"pad 0x3f6d49a action 1"), 2)
