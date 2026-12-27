"""Replay the held-out placement of the #115 trailing spot order writer."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-trailing-row-destinations"


class TrailingRowPlacement(unittest.TestCase):
    def test_replay_and_sibling_substitutions(self):
        output = subprocess.check_output([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT)
        self.assertEqual(output.splitlines(), [
            b"0x58eeb20 1687 -> 1889 placed fields 58",
            b"scale differs at [215, 216, 217, 218, 684, 685, 686, 687, 1347, 1348, 1349, 1350]",
            b"vector differs at [1801, 1802, 1803, 1804]",
            b"normal differs at [49, 50, 51, 52]",
            b"describe differs at [717, 718, 719, 720]",
        ])

    def test_mapped_row_unwind(self):
        unwind = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-spot-trailing-row"
        output = subprocess.check_output([sys.executable, "-B", str(unwind / "verify.py")], cwd=ROOT)
        self.assertEqual(output.splitlines(), (unwind / "results.tsv").read_bytes().splitlines())
