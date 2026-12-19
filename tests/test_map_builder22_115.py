"""Check the 22-byte map builder and threshold control."""
from pathlib import Path
import subprocess
import sys
import unittest


class MapBuilder22(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-map-builder22"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"threshold 64 vs 63 at +151",
            b"registered 1 412 384 380",
        ])
