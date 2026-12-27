"""RE-001 #3906. Offline controls for the borrowed index and slot collector."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-sweep-foundation-slot-collect'
probe = runpy.run_path(str(PACKET / 'replay.py'))


class SlotCollector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe['uc'].load_target()
        cls.doc = json.loads((PACKET / 'records.json').read_bytes())

    @classmethod
    def tearDownClass(cls):
        del cls.image

    def test_complete_symbol_and_frame(self):
        code, results = probe['compare'](self.doc, self.image)
        self.assertEqual(code, (PACKET / 'placed.bin').read_bytes())
        self.assertEqual(results, (PACKET / 'results.tsv').read_text())

    def test_every_field(self):
        for source in self.doc['records']:
            for i, offset in enumerate(probe['links'](source['start'])):
                with self.subTest(start=source['start'], offset=offset):
                    row = deepcopy(source)
                    row['relocations'][i][0] += 1
                    with self.assertRaisesRegex(ValueError, 'compiler reference'):
                        probe['place'](row, self.image.slots)
                    row = deepcopy(source)
                    raw = bytearray.fromhex(row['body'])
                    raw[offset] = 1
                    row['body'] = raw.hex()
                    with self.assertRaisesRegex(ValueError, 'displacement'):
                        probe['place'](row, self.image.slots)

    def test_every_slot(self):
        for source in self.doc['records']:
            for _, slot, _ in probe['links'](source['start']).values():
                if slot is not None:
                    with self.subTest(slot=slot), self.assertRaisesRegex(ValueError, 'binding'):
                        probe['place'](source, {**self.image.slots, slot: '0x0'})

    def test_spot_bodies_and_order(self):
        doc = deepcopy(self.doc)
        doc['records'].reverse()
        with self.assertRaisesRegex(ValueError, 'collector set'):
            probe['compare'](doc, self.image)
        doc = deepcopy(self.doc)
        for row in doc['records'][:2]:
            raw = bytearray.fromhex(row['body'])
            self.assertEqual(raw[139], 1)
            raw[139] = 0
            row['body'] = raw.hex()
        with self.assertRaisesRegex(ValueError, 'placed body'):
            probe['compare'](doc, self.image)

    def test_wrong_stride(self):
        doc = deepcopy(self.doc)
        row = doc['records'][-1]
        self.assertIn('10010000', row['body'])
        row['body'] = row['body'].replace('10010000', '08010000', 1)
        with self.assertRaisesRegex(ValueError, 'placed body'):
            probe['compare'](doc, self.image)

    def test_location_and_frame(self):
        doc = deepcopy(self.doc)
        doc['records'][-1]['sites'][0][1] += 1
        with self.assertRaisesRegex(ValueError, 'enumerate location'):
            probe['compare'](doc, self.image)
        doc = deepcopy(self.doc)
        doc['records'][-1]['frame']['cfa'] += '00'
        with self.assertRaisesRegex(ValueError, 'record digest'):
            probe['compare'](doc, self.image)
