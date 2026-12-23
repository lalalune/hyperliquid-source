"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class RingTreeSlices(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-ring-tree-slices"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x24b6520 0x2444fa0 0x24b5f90 44',
            b'0x45363d0 0x39077c0 0x4535e80 44',
            b'0x57e53d0 0x51e06d0 0x57e4e70 35',
            b'registered 3 924 867 864',
        ])
