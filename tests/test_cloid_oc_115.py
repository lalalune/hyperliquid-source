"""Check the parent sites, all destinations and the negative control."""
from pathlib import Path
import subprocess
import sys
import unittest


class CloidOc(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-006-i3915-cloid-oc"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x434e7d0 o c [129]",
            b"registered 1 573 523 517",
        ])
