"""Verify node #115 GossipRpcResponse, its three callers and 13 relocation fields."""
from pathlib import Path
import subprocess
import sys
import unittest


class RpcResponseTests(unittest.TestCase):
    def test_response(self):
        root = Path(__file__).resolve().parents[1]
        script = root / 'research/work-items/RE-005-node115-serialization-rpc-response/rebuild.py'
        result = subprocess.run([sys.executable, '-B', script, '--controls'], cwd=root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("0x2e466b0 raw 709 of 761 unique ['0x2e466b0'] non-reloc 709", result.stdout)
        self.assertIn('761 bit flips, 13 corrupt destinations detected', result.stdout)
