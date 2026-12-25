"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class RangeVersusOwner(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-range-versus-owner"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x3d573d0 1 0x64df4a0 0x3d5af10 0x64df4a0 0x3d54d70 0x64df4a0 0x63f0a50 0x64df4c0',
            b'registered 1 222 197 194',
        ])
