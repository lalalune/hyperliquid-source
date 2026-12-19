"""Check all direct list cleanup calls and paired argument patterns."""
from pathlib import Path
import subprocess
import sys
import unittest


class ListEntries(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-list-entries"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x231e880 0x231ef30 3",
            b"0x2956450 0x2959330 3",
            b"0x29fa060 0x29fb190 1",
            b"0x2a129f0 0x2a13dc0 1",
            b"registered 1 227 199 199",
        ])
