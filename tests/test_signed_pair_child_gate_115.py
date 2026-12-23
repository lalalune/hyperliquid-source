"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class SignedPairChildGate(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-signed-pair-child-gate"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2304060 2 0x23130f0 0x64df4a0 0x64df4a0',
            b'0x2304c90 2 0x22fa780 0x64df4a0 0x64df4a0',
            b'registered 2 242 220 218',
        ])
