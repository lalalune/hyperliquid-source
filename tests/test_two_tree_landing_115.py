"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class TwoTreeLanding(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-two-tree-landing"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x4df7d90 0x51dc470 0x5242510 0x5247710 4',
            b'0x4f33ea0 0x51dc470 0x5242510 0x5247710 3',
            b'registered 2 930 864 850',
        ])
