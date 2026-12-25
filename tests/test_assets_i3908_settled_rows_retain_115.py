"""RE-004 (#3908): node #115 `assets` totals of settled rows, 0x2317810 and 0x5b2c080."""
import copy
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3908-settled-rows-retain'
WINDOWS = ['node115-i3908-settled-rows-retain-2317810', 'node115-i3908-settled-rows-retain-5b2c080']


class SettledRowsRetainTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('i3908_settled_rows_retain', PACKET / 'census.py')
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.target = cls.census.Target()
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.body = (PACKET / 'bodies.bin').read_bytes()
        cls.rows = cls.doc['relocations'][0]

    def test_both_copies_match(self):
        results = self.census.verify(self.target)
        self.assertEqual([(r['bytes'], r['raw_equal_bytes']) for r in results], [(756, 664), (756, 681)])
        self.assertEqual(len(self.rows), 24)

    def test_any_corrupted_byte_outside_relocations_fails(self):
        masked = {r['offset'] + i for r in self.rows for i in range(4)}
        for at in range(len(self.body)):
            if at in masked:
                continue
            bad = bytearray(self.body)
            bad[at] ^= 1
            with self.assertRaises(ValueError):
                self.census.check(self.target, bytes(bad), self.rows, at % 2)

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
                self.census.check_fields(self.target, rows, i % 2)

    def test_the_copies_call_different_map_functions(self):
        fields = self.census.COPIES
        with self.assertRaises(ValueError):
            self.census.COPIES = [(*fields[0][:2], fields[1][2]), fields[1]]
            self.census.check_fields(self.target, self.rows, 0)
        self.census.COPIES = fields

    def test_registered_window(self):
        shard = json.loads((ROOT / 'research/byte-windows/assets-3908-dec24.json').read_text(encoding='utf-8'))
        matches = [w for w in shard['windows'] if w['id'] in WINDOWS]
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


if __name__ == '__main__':
    unittest.main()
