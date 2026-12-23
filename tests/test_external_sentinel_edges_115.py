"""Replay the comparison and its recorded log."""
"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class ExternalSentinelEdges(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-external-sentinel-edges"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2ab3ea0 0 0x2a9a390',
            b'0x3d115f0 0 0x3d0bff0',
            b'registered 2 23 15 15',
        ])


class ExternalSentinelEdges_main(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-external-sentinel-edges"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2ab3ea0 0 0x2a9a390',
            b'0x3d115f0 0 0x3d0bff0',
            b'registered 1 11 7 7',
        ])
