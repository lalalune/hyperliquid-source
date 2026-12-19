"""Check both the field wrapper and its same-build byte writer."""
from pathlib import Path
import subprocess
import sys
import unittest


class DataWrapper(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-005-i3912-data-wrapper"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x45a158 data",
            b"0x5f174d Unvalidated",
            b"0x5e90a1 expected tuple",
            b"registered 2 455 409 403",
        ])
