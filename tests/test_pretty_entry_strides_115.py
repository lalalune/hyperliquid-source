"""Check both slices and the inverse used for the item count."""
from pathlib import Path
import subprocess
import sys
import unittest


class PrettyEntryStrides(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-pretty-entry-strides"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"oh 40 0x3d52ea0 [166, 174, 188, 344, 356, 378, 408, 423]",
            b"dvp 80 0x3d53b20 [166, 174, 188, 344, 356, 378, 408, 423]",
            b"registered 2 1924 1766 1764",
        ])
