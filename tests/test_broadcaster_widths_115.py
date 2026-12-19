"""Compare the two downstream payload widths and error paths."""
from pathlib import Path
import subprocess
import sys
import unittest


class BroadcasterWidths(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-005-i3912-broadcaster-widths"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"tag 1 0x2277b70 20 tag 0 0x298c640 32",
            b"failures 0x22ec5ec 0x22ec608",
            b"registered 1 234 204 198",
        ])
