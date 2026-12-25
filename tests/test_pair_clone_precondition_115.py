"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class PairClonePrecondition(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-pair-clone-precondition"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2cac4d0 2 0x64df480 0x64df508 0x64df480 0x64df508 0x60eba0 0x644dca0 0x64df730 0x64df498 0x64df498 0x64df4a0 0x63f0a50',
            b'0x5644610 4 0x64df480 0x64df508 0x64df480 0x64df508 0x92a700 0x64aad28 0x64df730 0x64df498 0x64df498 0x64df4a0 0x63f0a50',
            b'registered 2 510 432 422',
        ])
