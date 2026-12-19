"""Check both order quantities against borrowed and owned serializer layouts."""
from pathlib import Path
import subprocess
import sys
import unittest


class OrderQuantity(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-010-i3919-borrowed-quantity"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x518917e totalSz 24",
            b"0x51891ad avgPx 32",
            b"borrowed +11 owned +27 difference 21",
            b"registered 1 276 247 244",
        ])
