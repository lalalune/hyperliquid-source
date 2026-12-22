"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class GatedHandleJoin(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-gated-handle-join"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5a45c10 3 0x5a41000 0x64dfdc8 0x5a44990 0x64dfdb8 0x5a52490 0x5a423a0 0x64df4c0 0x5a52490 0x63f0a50 0x64df4c0',
            b'registered 1 234 203 194',
        ])
