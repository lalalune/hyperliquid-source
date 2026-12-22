"""Check all eight calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class NestedVectorStrides(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-nested-vector-strides"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x3015da0 0x657ad8 4 64',
            b'0x3016a30 0x657c0c 4 56',
            b'registered 2 898 822 818',
        ])
