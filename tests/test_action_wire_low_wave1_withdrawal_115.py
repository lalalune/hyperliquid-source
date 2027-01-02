"""Controls for the lower-partition wave-1 source-provenance withdrawal."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / 'research/work-items/RE-005-node115-wire-low-wave1-withdrawal/verify.py'
spec = importlib.util.spec_from_file_location('withdrawal', PATH)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class WithdrawalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = M.V.Image(ROOT / 'artifacts/node/115/hl-node', True)
        cls.blob = (ROOT / M.BASE / 'placed.bin').read_bytes()
        cls.row = json.loads((PATH.parent / 'records.json').read_text(encoding='utf-8'))['records'][0]

    def test_replay(self):
        M.verify()

    def test_partition(self):
        row = copy.deepcopy(self.row)
        row['start'] = 0x43055b0
        with self.assertRaisesRegex(ValueError, 'partition'):
            M.check_row(self.node, row, self.blob)

    def test_extent(self):
        row = copy.deepcopy(self.row)
        row['end'] -= 1
        with self.assertRaisesRegex(ValueError, 'FDE extent'):
            M.check_row(self.node, row, self.blob)

    def test_mutated_operand_even_with_rehashed_source(self):
        row = copy.deepcopy(self.row)
        blob = bytearray(self.blob)
        start = row['source']['offset']
        blob[start + row['placed_fields'][0]['offset']] ^= 1
        row['source']['body_sha256'] = M.V.digest(blob[start:start+row['end']-row['start']])
        with self.assertRaisesRegex(ValueError, 'placed operand mismatch'):
            M.check_row(self.node, row, blob)

    def test_empty_placement_claim(self):
        row = copy.deepcopy(self.row)
        row['placed_fields'] = []
        with self.assertRaisesRegex(ValueError, 'no placed operands'):
            M.check_row(self.node, row, self.blob)
