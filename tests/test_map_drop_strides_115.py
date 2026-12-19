"""Check both map strides against all four dispatch tables."""
from pathlib import Path
import subprocess
import sys
import unittest


class MapDropStrides(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-map-drop-strides"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x3020300 0x6588f4 48",
            b"0x3022260 0x658b94 96",
            b"0x3022b20 0x658c90 96",
            b"0x30239f0 0x658e50 96",
            b"registered 4 1092 992 980",
        ])
