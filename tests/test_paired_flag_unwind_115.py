"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class PairedFlagUnwind(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-paired-flag-unwind"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2aab8c0 3 0x2aa9de0 0x64e6f18 0x64e6f18 0x63f0a50 0x64e6f18 0x63f0a50 0x64df4c0',
            b'0x2c939d0 3 0x2c92630 0x64e6f18 0x64e6f18 0x63f0a50 0x64e6f18 0x63f0a50 0x64df4c0',
            b'registered 2 384 328 328',
        ])
