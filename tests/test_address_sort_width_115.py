"""Check width at the sort dispatch and on both release paths."""
from pathlib import Path
import subprocess
import sys
import unittest


class AddressSortWidth(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3914-address-sort-width"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"sort cutoff 21 0x53e5830 0x152d5e0",
            b"stride 20 leaf 232 control 421",
            b"registered 1 412 379 376",
        ])
