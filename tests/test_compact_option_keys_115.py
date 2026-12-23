"""Check compact keys and optional payload offsets."""
from pathlib import Path
import subprocess
import sys
import unittest


class CompactOptionKeys(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-compact-option-keys"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2ec33e0 trigger 8 0x2ed89f0',
            b'0x508a990 trigger 8 0x51832d0',
            b'0x2ebafd0 debugDetails 12 0x2f18e80',
            b'0x5081bd0 liquidation 29 0x514c7b0',
            b'registered 4 1900 1770 1740',
        ])
