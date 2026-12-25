"""RE-004 (#3908): node #115 `assets` order status from fills, 0x2d3abc0 and 0x2d3aeb0."""
import copy
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3908-order-status-fills'


class OrderStatusFillsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('i3908_order_status_fills', PACKET / 'census.py')
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.target = cls.census.Target()
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.parts = [cls.bodies[w['source']['offset']:][:w['source']['length']] for w in cls.doc['windows']]

    def test_both_match(self):
        results = self.census.verify(self.target)
        self.assertEqual([(r['bytes'], r['raw_equal_bytes']) for r in results], [(743, 687), (763, 699)])
        self.assertEqual([len(rows) for rows in self.doc['relocations']], [14, 16])

    def test_any_corrupted_byte_outside_relocations_fails(self):
        for which, (body, rows) in enumerate(zip(self.parts, self.doc['relocations'])):
            masked = {r['offset'] + i for r in rows for i in range(4)}
            for at in set(range(len(body))) - masked:
                bad = bytearray(body)
                bad[at] ^= 1
                with self.assertRaises(ValueError):
                    self.census.check(self.target, bytes(bad), rows, which)

    def test_corrupted_relocation_field_fails_the_digest(self):
        bad = bytearray(self.bodies)
        bad[self.doc['relocations'][0][0]['offset']] ^= 1
        with self.assertRaisesRegex(ValueError, 'digest'):
            self.census.verify(self.target, bytes(bad))

    def test_wrong_destination_fails(self):
        for which, original in enumerate(self.doc['relocations']):
            for i in range(len(original)):
                rows = copy.deepcopy(original)
                rows[i]['addend'] += 1
                with self.subTest((which, i)), self.assertRaises((ValueError, KeyError)):
                    self.census.check_fields(self.target, rows, which)

    def test_swapped_tables_fail(self):
        for which, original in enumerate(self.doc['relocations']):
            rows = copy.deepcopy(original)
            price, size = [r for r in rows if 'POW10' in r['symbol']]
            price['symbol'], size['symbol'] = size['symbol'], price['symbol']
            with self.subTest(which), self.assertRaises(ValueError):
                self.census.check_fields(self.target, rows, which)

    def test_registered_windows(self):
        shard = json.loads((ROOT / 'research/byte-windows/assets-3908-dec24.json').read_text(encoding='utf-8'))
        rows = {w['id']: w.get('prior_candidate', w) for w in shard['windows']}
        self.assertEqual([rows[w['id']] for w in self.doc['windows']], self.doc['windows'])
        pins = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))['evidence_sha256']
        for name in ('bodies.bin', 'windows.json'):
            path = PACKET / name
            self.assertEqual(pins[path.relative_to(ROOT).as_posix()], hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
