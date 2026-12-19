"""Verify both bindings and the shorter prefix controls."""
from pathlib import Path
import subprocess
import sys
import unittest


class StorePrefix(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-store-prefix"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x3d57260 sites 4 stride 160 cleanup 0x3d540e0 control 0x3d560d0",
            b"0x3d8c110 sites 2 stride 160 cleanup 0x3d82690 control 0x3d89580",
            b"registered 2 724 668 668",
        ])
