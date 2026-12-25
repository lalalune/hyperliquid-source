"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class WrappedSpanOrder(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-wrapped-span-order"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x230c870 2 0x2480500 0x24acd80 0x24acd80 0x64df4a0 0x24acd80 0x64df4a0 0x63f0a50 0x64df4c0',
            b'registered 1 227 196 192',
        ])
