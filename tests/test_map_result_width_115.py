"""Check the fixed error arm and changed iterator binding."""
from pathlib import Path
import subprocess
import sys
import unittest


class MapResultWidth(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-map-result-width"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x1da9ac0 0x1dd23b3 0x1dd23c2 control [129, 133] tree 0x2442070",
            b"0x1daa7e0 0x1dc6b33 0x1dc6b42 control [129, 133] tree 0x2442070",
            b"registered 2 492 458 452",
        ])
