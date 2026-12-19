"""Distinguish collector identity from iterator key width."""
from pathlib import Path
import subprocess
import sys
import unittest


class BtreeKeyCollector(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-btree-key-collector"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"key 16 collector 258 step 545 differences length",
            b"key 24 collector 258 step 534 differences 50",
            b"key 20 collector 258 step 534 differences 0",
            b"registered 1 258 234 234",
        ])
