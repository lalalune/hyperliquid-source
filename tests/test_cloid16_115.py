"""Check both cloid call sites and a fixed output buffer with shorter input."""
from pathlib import Path
import subprocess
import sys
import unittest


class ClientOrderId(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-010-i3919-cloid16"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x5189223 cloid 0x91e452",
            b"0x51892c8 cloid 0x91e452",
            b"16 vs 15 at +94 with 34-byte output",
            b"registered 1 344 328 324",
        ])
