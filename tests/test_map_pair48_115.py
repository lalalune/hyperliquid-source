"""Check 56-byte rows and the 48-byte flat pair stride."""
from pathlib import Path
import subprocess
import sys
import unittest


class MapPair48(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-map-pair48"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x3d63000 56 48 [217]",
            b"registered 1 417 389 389",
        ])
