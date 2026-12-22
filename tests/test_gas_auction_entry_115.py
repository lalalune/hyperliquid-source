"""Check the gas auction ledger field order."""
from pathlib import Path
import subprocess
import sys
import unittest


class GasAuctionEntry(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-010-i3919-gas-auction-entry"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b'0x53d4870 0x53d2ff0 [21, 103]',
            b'registered 1 277 246 245',
        ])
