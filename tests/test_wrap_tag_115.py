"""Exercise all ring splits and the narrow tag control."""
from pathlib import Path
import subprocess
import sys
import unittest


class WrapTag(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-wrap-tag"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"narrow tag, outer unchanged, slice differences [60, 61, 108, 109]",
            b"range checks 11969",
            b"registered 1 203 179 175",
        ])
