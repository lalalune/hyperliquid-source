"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class ArcByteOption(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-arc-byte-option"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x457c3f0 0x64e6ec8 0x392e540 0',
            b'0x5a8e530 0x64ebc10 0x524ea80 5',
            b'compared 2 registered 1 247 211 207',
        ])
