"""Re-read the LedgerDelta JSON writer windows against node #115."""
from pathlib import Path
import subprocess
import sys
import unittest


class LedgerDeltaJson(unittest.TestCase):
    def test_check(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-010-node115-ledger-delta-json"
        log = subprocess.check_output([sys.executable, "-B", str(packet / "packet.py"), str(packet), "--check"], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertIn(b"2 functions, 6545 bytes", log)
