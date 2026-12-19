"""Verify both tracker result layouts and six distinct MessagePack decoder edges."""
from pathlib import Path
import subprocess
import sys
import unittest


class TrackerReaders(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-010-i3919-tracker-seq"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x199f25f 0x18bb480 0x1909810 TwapTracker 0",
            b"0x32cd36f 0x3043400 0x3235f10 TwapTracker 0",
            b"0x49dc81f 0x488c0d0 0x48d49d0 TwapTracker 0",
            b"0x19a07e3 0x18bbd90 0x1b8fc60 ValidatorL1VoteTracker 1",
            b"0x32ce8f3 0x3041030 0x30bf1b0 ValidatorL1VoteTracker 1",
            b"0x49ddda3 0x488fa80 0x4985220 ValidatorL1VoteTracker 1",
            b"registered 6 945 927 921",
        ])
