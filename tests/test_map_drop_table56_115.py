"""Check both MessagePack cleanup tables and all six calls."""
from pathlib import Path
import subprocess
import sys
import unittest


class MapDropTable56(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-map-drop-table56"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x30051b0 0x656258 [50, 50, 223, 223, 223, 144, 144]",
            b"0x3014aa0 0x657838 [50, 50, 223, 223, 223, 144, 144]",
            b"registered 2 530 478 474",
        ])
