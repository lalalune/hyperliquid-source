"""RE-001 #3914. TT reader names and complete L1 tracker streams."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-tracker-oracle-115"


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "needs node #115")
class TrackerOracle(unittest.TestCase):
    def test_tags_and_named_reader(self):
        out = subprocess.check_output([sys.executable, "-B", str(PACKET/"paths.py")], cwd=ROOT)
        # The first line also reports the installed Capstone version.
        self.assertEqual(out.splitlines()[1:], (PACKET/"paths.log").read_bytes().splitlines()[1:])

    def test_tracker_streams_and_mutations(self):
        out = subprocess.check_output([sys.executable, "-B", str(PACKET/"replay.py")], cwd=ROOT)
        self.assertEqual(out, (PACKET/"replay.log").read_bytes())
