"""RE-008. Static regression checks for the short proposal ordering path."""
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-consensus-low-proposal-order'


class ProposalOrder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = runpy.run_path(str(PACKET / 'verify.py'))
        cls.record = json.loads((PACKET / 'records.json').read_text())

    def test_static_match(self):
        self.api['verify'](False)

    def test_dispatch_mutations(self):
        ops = {int(k, 16): v for k, v in self.record['dispatch'].items()}
        for ip in ops:
            with self.subTest(ip=hex(ip)), self.assertRaises(ValueError):
                self.api['dispatch']({**ops, ip: 'nop'})

    def test_unwind_corruption(self):
        actual = self.record['windows'][0]['unwind']
        for field in ('cie', 'fde'):
            payload = bytearray.fromhex(actual[field])
            payload[-3] ^= 1
            with self.assertRaises(ValueError):
                self.api['compare_unwind'](actual, {**actual, field: payload.hex()})
