"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class TwoOffsetJoin(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-two-offset-join"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5a40910 7 0x5a4c110 0x5a50650 0x5a5ae00 0x5a51a80 0x5a41860 0x5a51a80 0x5a50650 0x5a51a80 0x63f0a50 0x64df4c0',
            b'registered 1 225 200 185',
        ])
