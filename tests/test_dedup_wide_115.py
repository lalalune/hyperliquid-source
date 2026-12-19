"""Check two iterator offsets and both pending-value paths."""
from pathlib import Path
import subprocess
import sys
import unittest


class DedupWide(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-dedup-wide"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x1c577e0 176 8 [21, 33, 45, 65, 71]",
            b"0x4c2ea90 200 24 [21, 33, 45, 65, 71]",
            b"registered 2 188 158 148",
        ])
