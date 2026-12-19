"""Verify all five stride expressions and the scratch row limit."""
from pathlib import Path
import subprocess
import sys
import unittest


class MapPromotionStride(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-map-promotion-stride"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"stride 48 witnesses 5 stack rows 85",
            b"registered 1 418 384 382",
        ])
