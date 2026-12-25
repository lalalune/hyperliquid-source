"""RE-004 (#3908): node #115 `assets` perp price text as non-zero units, 0x28b5a70 and 0x518e370."""
import copy
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3908-perp-price-text'


class PerpPriceTextTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('i3908_perp_price_text', PACKET / 'census.py')
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.target = cls.census.Target()
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.body = (PACKET / 'bodies.bin').read_bytes()
        cls.rows = cls.doc['relocations'][0]

    def test_both_copies_match(self):
        results = self.census.verify(self.target)
        self.assertEqual([(r['bytes'], r['raw_equal_bytes']) for r in results], [(798, 746), (798, 748)])
        self.assertEqual(len(self.rows), 13)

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
        for which in range(2):
            for i in range(len(self.rows)):
                rows = copy.deepcopy(self.rows)
                rows[i]['addend'] += 1
                with self.subTest((which, i)), self.assertRaises((ValueError, KeyError)):
                    self.census.check_fields(self.target, rows, which)

    def test_registered_window(self):
        shard = json.loads((ROOT / 'research/byte-windows/assets-3908-dec24.json').read_text(encoding='utf-8'))
        ids = {w['id'] for w in self.doc['windows']}
        self.assertEqual([w.get('prior_candidate', w) for w in shard['windows'] if w['id'] in ids], self.doc['windows'])
        pins = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))['evidence_sha256']
        for name in ('bodies.bin', 'windows.json'):
            path = PACKET / name
            self.assertEqual(pins[path.relative_to(ROOT).as_posix()], hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
