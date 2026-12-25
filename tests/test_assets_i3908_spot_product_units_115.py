"""RE-004 (#3908): node #115 `assets` spot product price units, 0x369f730."""
import copy
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3908-spot-product-units'


class SpotProductUnitsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('i3908_spot_product_units', PACKET / 'census.py')
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.target = cls.census.Target()
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.body = (PACKET / 'bodies.bin').read_bytes()
        cls.rows = cls.doc['relocations'][0]

    def test_whole_function_matches(self):
        result = self.census.verify(self.target)
        self.assertEqual((result['bytes'], result['raw_equal_bytes'], len(self.rows)), (544, 498, 12))

    def test_any_corrupted_byte_outside_relocations_fails(self):
        masked = {r['offset'] + i for r in self.rows for i in range(4)}
        for at in range(len(self.body)):
            if at in masked:
                continue
            bad = bytearray(self.body)
            bad[at] ^= 1
            with self.assertRaises(ValueError):
                self.census.check(self.target, bytes(bad), self.rows)

    def test_corrupted_relocation_field_fails_the_digest(self):
        bad = bytearray(self.body)
        bad[self.rows[0]['offset']] ^= 1
        with self.assertRaisesRegex(ValueError, 'digest'):
            self.census.verify(self.target, bytes(bad))

    def test_wrong_destination_fails(self):
        for i in range(len(self.rows)):
            rows = copy.deepcopy(self.rows)
            rows[i]['addend'] += 1
            with self.subTest(i), self.assertRaises((ValueError, KeyError)):
                self.census.check_fields(self.target, rows)

    def test_window_is_registered_by_the_other_packet_only(self):
        window = self.doc['windows'][0]
        own = json.loads((ROOT / 'research/byte-windows/assets-3908-dec24.json').read_text(encoding='utf-8'))
        self.assertNotIn(window['start'], [w['start'] for w in own['windows']])
        other = json.loads((ROOT / 'research/byte-windows/re-010-node115-exchange-decimal-votes.json').read_text(encoding='utf-8'))
        self.assertIn((window['start'], window['end']), [(w['start'], w['end']) for w in other['windows']])

    def test_lockfile_has_no_registry_entries(self):
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
