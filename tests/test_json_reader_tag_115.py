"""Check both tag displacements and the trailing whitespace guard."""
from pathlib import Path
import subprocess
import sys
import unittest


class JsonReaderTag(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-json-reader-tag"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"tag offsets 8 45 fixed differences [80, 227]",
            b"accepted trailing bytes [9, 10, 13, 32]",
            b"registered 1 277 260 257",
        ])
