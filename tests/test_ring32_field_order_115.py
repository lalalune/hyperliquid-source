"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class Ring32FieldOrder(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-ring32-field-order"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2301750 0x244be40 0x24752b0 36',
            b'0x594b380 0x51e48d0 0x524d700 8',
            b'0x2315db0 0x244be40 0x0 1',
            b'registered 3 713 660 653',
        ])
