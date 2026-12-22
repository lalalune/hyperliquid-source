"""Check pretty JSON parents and sequence collectors."""
from pathlib import Path
import subprocess
import sys
import unittest


class FrozenUserSets(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-frozen-user-sets"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x25a6bd0 0x293b130 0x254fa00 0x2630fd0',
            b'0x464c810 0x3d2b240 0x4614d00 0x3ee7590',
            b'0x50703e0 0x5aad100 0x5062510 0x4e1c140',
            b'registered 3 696 618 612',
        ])
