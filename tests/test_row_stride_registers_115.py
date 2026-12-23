"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class RowStrideRegisters(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-row-stride-registers"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x277ff30 4 0x64df4a0 0x2780350 0x64e4cb8 0x64df4a0 0x2776e90 0x64df4c0 0x64df4a0 0x63f0a50 0x64df4c0',
            b'0x594e120 2 0x64df4a0 0x5953e40 0x64e4cb8 0x64df4a0 0x59556b0 0x64df4c0 0x64df4a0 0x63f0a50 0x64df4c0',
            b'registered 2 608 538 525',
        ])
