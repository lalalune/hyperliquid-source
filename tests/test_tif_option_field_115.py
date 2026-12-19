"""Check the optional time field and reject the alternate enum."""
from pathlib import Path
import subprocess
import sys
import unittest


class TifOptionField(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-tif-option-field"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"Tif 0x44f83e0 0x4499dff control 49 59",
            b"registered 1 264 248 248",
        ])
