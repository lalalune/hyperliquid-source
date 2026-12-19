"""Rebuild the two asset iterator layouts and check both return paths."""
from pathlib import Path
import subprocess
import sys
import unittest


class MarketFoldContext(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-market-fold-context"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"context offsets 1984 4912 differences [52, 53]",
            b"registered 1 498 489 486",
        ])
