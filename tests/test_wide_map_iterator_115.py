"""Check both capacity expressions against the 160-byte deque consumer."""
from pathlib import Path
import subprocess
import sys
import unittest


class WideMapIterator(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-wide-map-iterator"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"stride 160 case offsets [42, 42, 137, 137, 137, 87, 87]",
            b"control differences [[119, 123, 158, 162], [119, 158], [123, 162], [123, 162]]",
            b"registered 1 179 153 151",
        ])
