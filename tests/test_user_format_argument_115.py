"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class UserFormatArgument(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-user-format-argument"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x24a77e0 0 0x64e0ae0 0x438f6b 0x64df6f0',
            b'0x53d4e60 0 0x64e0ae0 0x438f6b 0x64df6f0',
            b'registered 2 148 124 124',
        ])
