"""Check both cursor exits and distinguish the two compiler Node copies."""
from pathlib import Path
import subprocess
import sys
import unittest


class CursorPayload(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-010-i3919-cursor-payload"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"Node direct 196 separate copy 297 recursive calls +96 and +208",
            b"row 32 vs 16 [115, 183]",
            b"registered 1 200 183 180",
        ])
