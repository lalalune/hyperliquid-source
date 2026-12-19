"""Check two unwind paths and four alternative payloads."""
from pathlib import Path
import subprocess
import sys
import unittest


class TupleCleanup(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3906-tuple-cleanup"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"[u64; 1] 230 same bytes True",
            b"[u32; 2] 230 same bytes True",
            b"[u8; 8] 230 same bytes True",
            b"[u8; 16] 246 same bytes False",
            b"cleanup 0x1da4230 join 0x1dd3c83 resume 0x63f0a50",
            b"registered 1 230 213 210",
        ])
