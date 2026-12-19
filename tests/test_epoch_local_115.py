"""Check the parent sites, all destinations and the negative control."""
from pathlib import Path
import subprocess
import sys
import unittest


class EpochLocal(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-008-i3928-epoch-local"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x3be64e0 32 0x4159450 [180, 181]",
            b"0x3be66e0 80 0x4172540 [180, 181]",
            b"registered 2 1018 966 954",
        ])
