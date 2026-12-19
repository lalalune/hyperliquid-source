"""Bind both input offsets and payload paths in the shared Result serializer."""
from pathlib import Path
import subprocess
import sys
import unittest


class ResultArgumentOffsets(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-result-argument-offsets"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"tag offsets [32, 88]",
            b"wrong tag displacement [10]",
            b"registered 1 691 632 631",
        ])
