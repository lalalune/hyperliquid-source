"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class PairedListOwnership(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-paired-list-ownership"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x36d99a0 6 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x3d07b50 3 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x3f376f0 3 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x36db760 6 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x3d0c4e0 3 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x3f3bca0 3 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'registered 6 2682 2562 2562',
        ])
