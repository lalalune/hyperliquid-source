"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class HeaderResetScope(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-header-reset-scope"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x36e0c60 1 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'0x3d134f0 1 0x64df4a0 0x64df4a0 0x64df4a0 0x63f0a50',
            b'registered 2 430 398 398',
        ])
