"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class NicheVersusSignedGate(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-niche-versus-signed-gate"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x29e8ec0 5 0x29ecb50 0x64e6cd8 0x29e3690 0x64e4fb0 0x64df4a0 0x64df4a0 0x64df4a0 0x64e6cd8 0x29e3690 0x29edce0 0x64df4a0 0x63f0a50 0x64df4c0',
            b'registered 1 302 254 250',
        ])
