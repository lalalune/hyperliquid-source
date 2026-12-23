"""Replay the comparison and its recorded log."""
"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class PairedDataKeyGrowth(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-paired-data-key-growth"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x245b4b0 1 0x5f174d 0x22781c0 0x231e050 0x231e050',
            b'0x44f6e80 1 0x7db279 0x41a1c10 0x43bd910 0x43bd910',
            b'registered 2 380 348 348',
        ])


class PairedDataKeyGrowth_main(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-paired-data-key-growth"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x245b4b0 1 0x5f174d 0x22781c0 0x231e050 0x231e050',
            b'0x44f6e80 1 0x7db279 0x41a1c10 0x43bd910 0x43bd910',
            b'registered 1 190 174 174',
        ])
