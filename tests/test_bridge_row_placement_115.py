"""Offline replay of the three serializer placements from the #3917 scope audit."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-bridge-row-placement"


class BridgeRowPlacement(unittest.TestCase):
    def test_placements_and_wrong_siblings(self):
        log = subprocess.check_output([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT)
        self.assertEqual(log.splitlines(), [
            b"0x5afcc70 355 -> 402 other sites 11 of 13 wrong sibling differs at [228, 229, 230]",
            b"0x5afd6b0 355 -> 402 other sites 11 of 13 wrong sibling differs at [81, 82, 83]",
            b"0x44d46b0 696 -> 770 other sites 15 of 20 wrong sibling differs at [304, 305, 306, 307]",
        ])

    def test_six_unit_unwinds(self):
        sweep = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-bridge-rows"
        log = subprocess.check_output([sys.executable, "-B", str(sweep / "verify.py")], cwd=ROOT)
        self.assertEqual(log.splitlines(), (sweep / "results.tsv").read_bytes().splitlines())

    def test_withdrawal_paths(self):
        log = subprocess.check_output([sys.executable, "-B", str(PACKET / "paths.py")], cwd=ROOT)
        self.assertEqual(log.splitlines(), (PACKET / "paths.log").read_bytes().splitlines())
