"""Check the parent sites, all destinations and the negative control."""
from pathlib import Path
import subprocess
import sys
import unittest


class RoleDefault(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-007-i3920-role-default"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x4490a70 0x4490790 [255]",
            b"0x547cd90 0x547c280 [255]",
            b"registered 2 920 800 792",
        ])
