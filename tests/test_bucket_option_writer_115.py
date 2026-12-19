"""Verify both counter addresses and reject the same-shape alternative."""
from pathlib import Path
import subprocess
import sys
import unittest


class BucketOptionWriter(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-bucket-option-writer"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"fields [(48, 56), (64, 72)]",
            b"mismatched edges [103, 183, 248, 255, 299, 338, 377, 425, 467]",
            b"registered 1 483 445 443",
        ])
