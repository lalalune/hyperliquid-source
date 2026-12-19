"""Check the normal and unwind scales independently."""
from pathlib import Path
import subprocess
import sys
import unittest


class NestedRow32(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-nested-row32"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"outer row 56 inner 32 control 16 differences 185 and 90",
            b"row 0x5b15900 tree 0x51dcbd0",
            b"registered 1 308 291 288",
        ])
