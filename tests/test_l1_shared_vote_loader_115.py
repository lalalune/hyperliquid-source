"""RE-001 #3914 vote loader and its Rust comparison."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-vote-loader-115"


class VoteLoader(unittest.TestCase):
    def test_tracker_calls_unwind_and_deduplication(self):
        subprocess.run([sys.executable, "-B", str(PACKET / "check.py")], cwd=ROOT, check=True)

    def test_registered_operands(self):
        checker = ROOT / "research/work-items/RE-002-node115-deque-pair-vec-collect/tools/packet.py"
        result = subprocess.check_output(
            [sys.executable, "-B", str(checker), str(PACKET), "--check"], cwd=ROOT, text=True)
        self.assertEqual(result, (PACKET / "offline.log").read_text().split("\n", 1)[1])
