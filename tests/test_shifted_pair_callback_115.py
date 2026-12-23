"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class ShiftedPairCallback(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-shifted-pair-callback"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5a8e230 0 0x64df4a0 0x5249e80 0x64df4a0 0x64df4a0 0x5249e80 0x64df4a0 0x64df4c0 0x64df4a0 0x63f0a50',
            b'registered 1 233 204 197',
        ])
