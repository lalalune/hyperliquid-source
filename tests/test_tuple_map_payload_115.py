"""Check all eight calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class TupleMapPayload(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-tuple-map-payload"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x300e940 0x656f24 4 [59, 60]',
            b'registered 1 265 230 229',
        ])
