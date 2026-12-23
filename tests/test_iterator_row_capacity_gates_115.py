"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class IteratorRowCapacityGates(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-iterator-row-capacity-gates"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2828af0 2 0x64df4a0 0x64df4a0',
            b'0x282a400 6 0x64df4a0 0x64df4a0',
            b'0x3d64fd0 2 0x64df4a0 0x64df4a0',
            b'0x59d2be0 4 0x64df4a0 0x64df4a0',
            b'registered 4 1220 1190 1188',
        ])
