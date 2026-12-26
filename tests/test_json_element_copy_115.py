"""Verify the reader's element representation and all six output stores."""
from pathlib import Path
import subprocess
import sys
import unittest


class JsonElementCopy(unittest.TestCase):
    def test_element(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-node115-heartbeat-config"
        log = subprocess.check_output([sys.executable, "-B", str(packet / "elements.py")], cwd=root)
        self.assertEqual(log, (packet / "elements.log").read_bytes())
        stores = [line.split() for line in log.splitlines() if b" dst " in line]
        self.assertEqual([int(s[3]) for s in stores], [4, 0, 6, 7, 15, 19])
        self.assertEqual(log.count(b"rejected "), 8)
