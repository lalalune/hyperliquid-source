"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class NoVoterDiagnostic(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-no-voter-diagnostic"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x4c373f0 9 0x913360 0x64e1f18',
            b'0x1c62800 3 0x5cd6d0 0x64e1f18',
            b'registered 2 38 22 22',
        ])
