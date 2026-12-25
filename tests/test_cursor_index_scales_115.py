"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class CursorIndexScales(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-cursor-index-scales"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x3d60330 0x3904b80 0x3d56f80 72 16 3',
            b'0x3d60c20 0x3905690 0x3d548b0 40 8 1',
            b'registered 2 842 786 786',
        ])
