"""Check the oid parent and decimal writer."""
from pathlib import Path
import subprocess
import sys
import unittest


class CompactOidDelegate(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-compact-oid-delegate"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x2ebb830 oid 0x2f160c0 0x2ee1ee0',
            b'registered 1 387 358 351',
        ])
