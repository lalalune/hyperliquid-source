"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class StateThreeFlag(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-state-three-flag"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2ca9ec0 0x2cc1120 0x2c845c0 0x2c9d280',
            b'0x5a5a510 0x5a64aa0 0x5a3d030 0x5a50650',
            b'0x5a44a10 0x5a60a50 0x5a41860 0x5a5ae00',
            b'registered 3 296 240 236',
        ])
