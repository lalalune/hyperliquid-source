"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class PairedJsonRows(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-paired-json-rows"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x3d06c20 0x3c82f90 0x393f5f0 0x4530fe0 [1, 3, 4, 6]',
            b'0x3d08250 0x3c87500 0x393f900 0x4532250 [1, 3, 4, 6]',
            b'registered 2 812 742 732',
        ])
