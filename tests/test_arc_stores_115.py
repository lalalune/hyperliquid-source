"""Check both shared-store callers and a six-byte control."""
from pathlib import Path
import subprocess
import sys
import unittest


class ArcStores(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-arc-stores"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"stride 5 vs 6 221 224",
            b"registered 2 442 400 394",
        ])
