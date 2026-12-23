"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class ListNodeStrides(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-list-node-strides"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x36ce890 1 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x36d1e10 1 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x36d9ff0 3 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x3ceef50 1 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x3cf4ca0 1 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x36d2100 3 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x36d4bf0 3 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x3cf4f90 3 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'registered 8 2428 2300 2300',
        ])
