"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class NestedTableRelease(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-nested-table-release"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x301d720 0x658574 4 [201, 223, 344, 366]',
            b'registered 1 392 340 336',
        ])
