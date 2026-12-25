"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class PairedMapExits(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-paired-map-exits"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x24ae690 0x244be40 0x24aa710 6',
            b'0x277b250 0x244be40 0x2775780 7',
            b'0x57dbb30 0x51e48d0 0x57d70d0 6',
            b'0x5b165d0 0x51e48d0 0x5b0ad00 16',
            b'registered 4 1104 1000 992',
        ])
