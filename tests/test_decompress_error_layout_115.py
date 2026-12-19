"""Check the constructor against table entries for drop and payload access."""
from pathlib import Path
import subprocess
import sys
import unittest


class DecompressErrorLayout(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-012-i3911-decompress-error-layout"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"drop 0x477a940 field 0x4775b10 payload 56 24",
            b"release 80 0x477a967 0x477a97a",
            b"registered 1 176 154 152",
        ])
