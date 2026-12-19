"""Replay both row-width controls and hashbrown panic locations."""
from pathlib import Path
import subprocess
import sys
import unittest


class TableRowWidth(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-table-row-width"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"hashbrown 2489 9 self.bucket_mask + 1",
            b"hashbrown 169 43 let len = ctrl_offset.checked_add(buckets + Group::WIDTH)?;",
            b"row bytes 48 differences [95, 171]",
            b"row bytes 192 differences [95, 171]",
            b"registered 1 192 164 164",
        ])
