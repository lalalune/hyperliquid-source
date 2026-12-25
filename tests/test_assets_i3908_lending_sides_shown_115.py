"""RE-004 (#3908): node #115 `assets` both sides of a lending position as decimals, 0x2f0f090."""
import copy
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3908-lending-sides-shown'


class LendingSidesShownTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('i3908_lending_sides_shown', PACKET / 'census.py')
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.target = cls.census.Target()
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.body = (PACKET / 'bodies.bin').read_bytes()
        cls.rows = cls.doc['relocations'][0]

    def test_function_matches(self):
        results = self.census.verify(self.target)
        self.assertEqual([(r['bytes'], r['raw_equal_bytes']) for r in results], [(790, 720)])
        self.assertEqual(len(self.rows), 18)

    def test_any_corrupted_byte_outside_relocations_fails(self):
        masked = {r['offset'] + i for r in self.rows for i in range(4)}
        for at in range(len(self.body)):
            if at in masked:
                continue
            bad = bytearray(self.body)
            bad[at] ^= 1
            with self.assertRaises(ValueError):
                self.census.check(self.target, bytes(bad), self.rows, 0)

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
                self.census.check_fields(self.target, rows, 0)

    def test_corrupted_constant_fails(self):
        constants = [i for i, r in enumerate(self.rows) if 'constant' in r]
        self.assertEqual(len(constants), 10)
        for i in constants:
            rows = copy.deepcopy(self.rows)
            value = bytearray.fromhex(rows[i]['constant'])
            value[0] ^= 1
            rows[i]['constant'] = value.hex()
            with self.subTest(i), self.assertRaises(ValueError):
                self.census.check_fields(self.target, rows, 0)

    def test_registered_window(self):
        shard = json.loads((ROOT / 'research/byte-windows/assets-3908-dec24.json').read_text(encoding='utf-8'))
        window = self.doc['windows'][0]
        matches = [w for w in shard['windows'] if w['id'] == window['id']]
        self.assertEqual(len(matches), 1)
        live = matches[0]
        self.assertEqual((live['start'], live['end'], live['target_body_sha256']), (window['start'], window['end'], window['target_body_sha256']))
        cur = live
        while cur.get('evidence') != window['evidence'] and 'prior_candidate' in cur:
            cur = cur['prior_candidate']
        self.assertEqual(cur, window)
        pins = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))['evidence_sha256']
        for name in ('bodies.bin', 'windows.json'):
            path = PACKET / name
            self.assertEqual(pins[path.relative_to(ROOT).as_posix()], hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
