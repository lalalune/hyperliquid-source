"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class PairedRingCapacity(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-paired-ring-capacity"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x3001470 0x655d50 3 48 [165, 256]',
            b'0x301ee60 0x6587a4 3 96 [165, 256]',
            b'compared 2 registered 1 554 503 498',
        ])
