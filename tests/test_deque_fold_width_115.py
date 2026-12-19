"""Check both fold entries and distinguish four- and eight-byte elements."""
from pathlib import Path
import subprocess
import sys
import unittest


class DequeFoldWidth(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-deque-fold-width"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"narrow control 137 194 437 497 627 641",
            b"registered 1 654 622 622",
        ])
