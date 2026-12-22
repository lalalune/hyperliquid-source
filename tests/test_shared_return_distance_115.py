"""Check the decoder calls and the alternate error argument."""
from pathlib import Path
import subprocess
import sys
import unittest


class SharedReturnDistance(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-shared-return-distance"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5a4a630 2 0x5a45c10 0x5a41000 0x5a41000 0x5a44990 0x63f0a50 0x63f0a50',
            b'registered 1 0 0 unmatched extent 188 186',
        ])
