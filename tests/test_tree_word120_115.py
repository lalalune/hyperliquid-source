"""Check the caller, cleanup and layout control."""
from pathlib import Path
import subprocess
import sys
import unittest


class TreeWord120(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3929-tree-word120"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x23aaf20 0x4f376f0 [173]",
            b"0x23b1160 0x4f3e060 [151]",
            b"registered 2 762 694 690",
        ])
