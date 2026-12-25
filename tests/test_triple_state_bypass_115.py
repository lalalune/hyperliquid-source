"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class TripleStateBypass(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-triple-state-bypass"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2ac0710 32 0x64e7278 0x64e72d8 0x64e7280 0x64e72d8 0x64e7280 0x63f0a50 0x64df4c0',
            b'registered 1 154 126 126',
        ])
