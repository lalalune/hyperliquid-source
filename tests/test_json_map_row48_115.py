"""Check both JSON cleanup placements with the wide row control."""
from pathlib import Path
import subprocess
import sys
import unittest


class JsonMapRow48(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-json-map-row48"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x2de9ee0 calls 4 stride 48",
            b"0x2dee930 calls 4 stride 48",
            b"registered 2 604 552 548",
        ])
