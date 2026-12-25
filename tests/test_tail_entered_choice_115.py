"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class TailEnteredChoice(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-tail-entered-choice"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2a92c60 1 0x64dfdc8 0x64dfdb8 0x2abc7e0 0x64df4a0 0x64df4a0 0x2abc7e0 0x64df4c0 0x2abc870 0x63f0a50',
            b'registered 1 176 143 140',
        ])
