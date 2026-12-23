"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class SharedTableAllocation(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-shared-table-allocation"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5a8c180 0 0x64df4a0 0x64df4a0 0x64df4a0 0x64e1088 0x5a39fb0 0x5a39fb0 0x64df4a0 0x5a4d200 0x64df4a0 0x64df4a0 0x64e1088 0x5a39fb0 0x5a39fb0 0x5a5b1e0 0x64df4a0 0x63f0a50 0x64df4c0',
            b'registered 1 402 345 334',
        ])
