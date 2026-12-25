"""RE-004 (#3908): node #115 `assets` spot price moved by a fraction, 0x3695f00."""
import copy
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3908-spot-slipped-price'
WINDOW = 'node115-i3908-spot-slipped-price-3695f00'


class SpotSlippedPriceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('i3908_spot_slipped_price', PACKET / 'census.py')
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.target = cls.census.Target()
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.body = (PACKET / 'bodies.bin').read_bytes()
        cls.rows = cls.doc['relocations'][0]

    def test_whole_function_matches(self):
        result = self.census.verify(self.target)
        self.assertEqual((result['bytes'], result['raw_equal_bytes'], len(self.rows)), (730, 672, 15))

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

    def test_registered_window(self):
        shard = json.loads((ROOT / 'research/byte-windows/assets-3908-dec24.json').read_text(encoding='utf-8'))
        matches = [w for w in shard['windows'] if w['id'] == WINDOW]
        self.assertEqual(len(matches), len(self.doc['windows']))
        for live, exp in zip(matches, self.doc['windows']):
            self.assertEqual((live['start'], live['end'], live['target_body_sha256']), (exp['start'], exp['end'], exp['target_body_sha256']))
            cur = live
            while cur.get('evidence') != exp['evidence'] and 'prior_candidate' in cur:
                cur = cur['prior_candidate']
            self.assertEqual(cur, exp)
        pins = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))['evidence_sha256']
        for name in ('bodies.bin', 'windows.json'):
            path = PACKET / name
            self.assertEqual(pins[path.relative_to(ROOT).as_posix()], hashlib.sha256(path.read_bytes()).hexdigest())

    def test_lockfile_has_no_registry_entries(self):
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
