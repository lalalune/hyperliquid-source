"""Node #115 fee trial request, including the fourth out-of-line conversion."""
import json
from pathlib import Path
import runpy
import unittest


class TrialRateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        folder = root / 'research/work-items/RE-004-i3913-a-trial-rates'
        cls.api = runpy.run_path(str(folder / 'verify.py'))
        cls.record = json.loads((folder / 'records.json').read_text())
        cls.objects = cls.api['saved'](cls.record)
        read, cls.slots, _ = cls.api['native_data']()
        cls.read = staticmethod(read)

    def test_replay(self):
        self.assertEqual(self.api['analyze'](self.objects), self.record)
        self.assertEqual(self.record['raw_equal_bytes'], 867)
        self.assertEqual(self.record['helper']['raw_equal_bytes'], 325)
        self.assertEqual(self.record['lower_candidates'], [0x36a5540])

    def test_every_bit_including_displacements(self):
        compare = self.api['compare']
        for va, (body, fields) in self.objects.items():
            native = bytearray(self.read(va, len(body)))
            for i in range(len(body)):
                for bit in range(8):
                    native[i] ^= 1 << bit
                    with self.assertRaises(ValueError, msg=(va, i, bit)):
                        compare(va, body, native, fields, self.slots)
                    native[i] ^= 1 << bit

    def test_reject_placed_missing_and_swapped_fields(self):
        compare = self.api['compare']
        for va, (body, fields) in self.objects.items():
            native = self.read(va, len(body))
            for i, r in enumerate(fields):
                placed = bytearray(body)
                off = r['offset']
                placed[off:off+4] = native[off:off+4]
                with self.assertRaisesRegex(ValueError, 'placed'):
                    compare(va, placed, native, fields, self.slots)
                for change in [{'width': 5}, {'addend': 0}, {'type': 2},
                               {'symbol': fields[(i+1) % len(fields)]['symbol']}]:
                    altered = fields.copy()
                    altered[i] = dict(r, **change)
                    with self.assertRaises(ValueError):
                        compare(va, body, native, altered, self.slots)
            with self.assertRaises(ValueError):
                compare(va, body, native, fields[:-1], self.slots)
            with self.assertRaises(ValueError):
                compare(va, body[:-1], native, fields, self.slots)
            for slot in self.slots:
                with self.assertRaisesRegex(ValueError, 'GOT'):
                    compare(va, body, native, fields, {**self.slots, slot: self.slots[slot]+1})

    def test_solvency_constants_and_xrefs(self):
        for site in [0x36a5c24, 0x36a59d0, 0x459388, 0x79d4d0]:
            def changed(address, size):
                buf = bytearray(self.read(address, size))
                if address == site:
                    buf[-1] ^= 1
                return buf
            with self.assertRaises(ValueError):
                self.api['constants'](changed)
