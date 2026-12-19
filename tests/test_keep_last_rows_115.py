"""Check three keep-last loops, controls and caller thresholds."""
from pathlib import Path
import subprocess
import sys
import unittest


class KeepLastRows(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-keep-last-rows"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"22 0x3c6d500 0x3d9b280 357 keep-first max 227",
            b"48 0x4d55d28 0x5b2c860 326 keep-first max 238",
            b"80 0x4d545b1 0x5b2cb80 436 keep-first max 256",
            b"registered 3 1119 1119 1119",
        ])
