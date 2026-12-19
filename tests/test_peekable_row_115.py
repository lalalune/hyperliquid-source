"""Test the cache and remaining-row comparison with its nested Option control."""
from pathlib import Path
import subprocess
import sys
import unittest


class PeekableRow(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-peekable-row"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"extra option differences [22, 80, 133]",
            b"0x35493b0 ['0x3549ce0', '0x3549d2f'] 0x34aaf90",
            b"registered 1 179 167 167",
        ])
