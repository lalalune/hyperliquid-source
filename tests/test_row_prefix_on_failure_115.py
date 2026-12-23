"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class RowPrefixOnFailure(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-row-prefix-on-failure"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2327150 1 0x22fdb10 0x2313280 0x22fdb10 0x64df4c0 0x230ca00 0x63f0a50 0x64df4c0',
            b'registered 1 167 139 139',
        ])
