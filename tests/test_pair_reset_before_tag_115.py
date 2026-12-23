"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class PairResetBeforeTag(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-pair-reset-before-tag"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x36e1730 1 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x3d160b0 1 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'registered 2 674 642 642',
        ])
