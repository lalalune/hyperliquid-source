"""Check both caller allocation sizes against the 40-byte iterator stride."""
from pathlib import Path
import subprocess
import sys
import unittest


class OuterRow(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-outer-row40"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"outer row 40 inner 32 control 16 differences 205 and 90",
            b"row 0x3d84320 tree 0x3905690",
            b"registered 1 324 304 304",
        ])
