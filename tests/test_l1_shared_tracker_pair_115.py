"""RE-001 #3914. The wrong record type can have an identical tuple writer."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-tracker-pairs-115"


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "needs node #115")
class TrackerPair(unittest.TestCase):
    def test_pair_and_different_value_record(self):
        output = subprocess.check_output([sys.executable, "-B", str(PACKET / "register.py")], cwd=ROOT)
        self.assertEqual(output, (PACKET / "offline.log").read_bytes())

    def test_compact_and_named_tracker_bytes(self):
        output = subprocess.check_output([sys.executable, "-B", str(PACKET / "replay.py")], cwd=ROOT)
        self.assertEqual(output, (PACKET / "replay.log").read_bytes())
