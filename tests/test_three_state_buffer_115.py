"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class ThreeStateBuffer(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-three-state-buffer"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2a93ba0 6 0x2aafb80 0x64df4a0 0x2ac3a80 0x64df4a0 0x2ac3a80 0x64df4c0 0x63f0a50',
            b'0x2c826a0 4 0x2c95d40 0x64df4a0 0x2ca6e30 0x64df4a0 0x2ca6e30 0x64df4c0 0x63f0a50',
            b'registered 2 352 304 296',
        ])
