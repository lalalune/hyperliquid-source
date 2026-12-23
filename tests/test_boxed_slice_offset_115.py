"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class BoxedSliceOffset(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-boxed-slice-offset"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x594de60 2 0x5956b80 0x64df4a0 0x64df4a0 0x63f0a50 0x5956b80 0x64df4c0',
            b'compared 1 registered 0 225 209 201',
        ])
