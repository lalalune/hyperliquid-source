import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-i3915-perp-place-closures-match'
WANT = {'0x2c3cf30': (936, 868, 18), '0x5598040': (936, 879, 18), '0x2c3cb80': (944, 875, 18), '0x559c760': (944, 887, 18), '0x559cd60': (936, 879, 18), '0x559d110': (944, 889, 18)}
spec = importlib.util.spec_from_file_location('perp_place_closures_match_check', PACKET / 'check.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class PerpPlaceClosuresMatchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = check.verify()
        cls.node = check.Node()

    def test_extents_and_raw_counts(self):
        self.assertEqual({r['address']: (r['size'], r['raw_equal_bytes'], len(r['relocations'])) for r in self.doc['records']}, WANT)

    def test_changed_operand_is_found(self):
        for r in self.doc['records']:
            for field, operand in zip(r['relocations'], r['operands']):
                moved = dict(field, addend=field['addend'] + 1)
                self.assertNotEqual(hex(check.destination(self.node, r['start'], moved)), operand['destination'])

    def test_no_operand_is_wrong_or_unknown(self):
        for r in self.doc['records']:
            for operand in r['operands']:
                self.assertNotIn(operand['status'], ('WRONG', 'UNKNOWN', 'DIFFERENT DATA'))

    def test_registered(self):
        rows = {w['id']: w for w in json.loads((ROOT / 'research/byte-windows/seven-exchange-03-1226.json').read_text())['windows']}
        found = {w['start'] for w in rows.values() if 'RE-006-i3915-perp-place-closures-match' in w['evidence']}
        self.assertEqual(found, {r['start'] for r in self.doc['records']})


if __name__ == '__main__':
    unittest.main()
