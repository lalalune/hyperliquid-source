"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class TaggedStrideChange(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-tagged-stride-change"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2300650 1 0x230af10 0x64df4a0 0x230af10 0x64df4a0 0x63f0a50 0x64df4c0',
            b'0x2305a10 1 0x230af10 0x64df4a0 0x230af10 0x64df4a0 0x63f0a50 0x64df4c0',
            b'registered 2 389 349 341',
        ])
