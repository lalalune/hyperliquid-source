"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class FixedArcVariableStride(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-fixed-arc-variable-stride"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5a8c320 0 0x524c6b0 0x585fa30 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x5a8e090 0 0x5245be0 0x585d9b0 0x64df4a0 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'registered 2 356 310 300',
        ])
