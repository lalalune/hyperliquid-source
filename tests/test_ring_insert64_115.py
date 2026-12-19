"""Check growth, wrap copy, panic metadata and cleanup."""
from pathlib import Path
import subprocess
import sys
import unittest


class RingCompact(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-ring-insert64"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x57eec30 0x580f210 0x57e4580",
            b"registered 1 307 278 271",
        ])
