"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class ReverseFieldGuards(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-reverse-field-guards"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2a9fba0 3 0x2ac3a80 0x2a93270 0x64e7220 0x2abca20 0x2a93270 0x64e7220 0x2abca20 0x63f0a50 0x64df4c0',
            b'registered 1 141 108 105',
        ])
