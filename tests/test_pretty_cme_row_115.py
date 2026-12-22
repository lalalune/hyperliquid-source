"""Check the pretty c m e delegates and close path."""
from pathlib import Path
import subprocess
import sys
import unittest


class PrettyCmeRow(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-pretty-cme-row"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x5b06790 0x5059500 c m e 0x5b56530',
            b'registered 1 316 276 272',
        ])
