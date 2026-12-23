"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class ReversedChoiceBlocks(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-reversed-choice-blocks"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2a95c40 7 0x64dfdc8 0x64dfdc8 0x64dfdb8 0x64dfdb8 0x2abc7e0 0x2abc7e0 0x64df4c0 0x2abc7e0 0x63f0a50 0x64df4c0',
            b'registered 1 253 210 207',
        ])
