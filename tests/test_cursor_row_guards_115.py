"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class CursorRowGuards(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-cursor-row-guards"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x59d0380 0x51dcbd0 0x5959460 104 32 32 3',
            b'0x59d1730 0x51df460 0x59450b0 56 8 32 1',
            b'0x59d3ab0 0x51e11e0 0x594ed40 56 24 96 3',
            b'0x59d3e10 0x51db960 0x5948320 56 24 16 3',
            b'0x59d4740 0x51e78c0 0x594ec90 56 24 112 3',
            b'0x59d48f0 0x51e11e0 0x594fa50 56 24 96 3',
            b'0x59d52b0 0x51e78c0 0x594f8b0 56 24 112 3',
            b'registered 7 2951 2790 2755',
        ])
