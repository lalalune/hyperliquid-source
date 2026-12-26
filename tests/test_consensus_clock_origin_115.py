"""Replay the two clock origins and the RPC timeout report on pinned node #115."""
from pathlib import Path
import subprocess
import sys
import unittest


class ConsensusClockOrigin(unittest.TestCase):
    def test_clock_and_label(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-node115-consensus-timeout-chain"
        log = subprocess.check_output([sys.executable, "-B", str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "clock.log").read_bytes())
        self.assertIn(b"lu::timeout consensus_handle_rpc: deadline has elapsed", log)
        self.assertEqual(log.count(b"rejected 0x"), 14)
