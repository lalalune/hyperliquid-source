"""Check the snapshot caller and the reduced enum control."""
from pathlib import Path
import subprocess
import sys
import unittest


class SnapshotDedup(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-snapshot-dedup"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x1c58ed0 80 24 [10]",
            b"registered 1 91 76 71",
        ])
