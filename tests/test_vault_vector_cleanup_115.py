"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class VaultVectorCleanup(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-vault-vector-cleanup"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x23297e0 0x2447f90 0x230f770 8',
            b'0x5b4d2c0 0x51dc470 0x5b23760 1',
            b'registered 2 616 580 576',
        ])
