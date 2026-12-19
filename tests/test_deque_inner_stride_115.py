"""Check the independent inner size controls and both cleanup edges."""
from pathlib import Path
import subprocess
import sys
import unittest


class DequeInnerStride(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-deque-inner-stride"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"inner bytes 24 differences [156, 289]",
            b"inner bytes 48 differences [152, 156, 285, 289]",
            b"cleanup 0x3dda5b0 0x3dda9b1 0x3d8a8c0 resume 0x63f0a50",
            b"registered 1 297 285 285",
        ])
