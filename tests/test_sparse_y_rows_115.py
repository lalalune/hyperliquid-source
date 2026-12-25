"""Check sparse y row keys and unsigned destinations."""
from pathlib import Path
import subprocess
import sys
import unittest


class SparseYRows(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-sparse-y-rows"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x23cbca0 0x2bbe3a0 0x25e9f10 [183, 277, 371, 461]',
            b'0x537d8d0 0x5a09530 0x57cfd20 [183, 277, 371, 461]',
            b'registered 2 1726 1634 1614',
        ])
