"""Exact qword FDE-extent controls for mempool_txs_record_115.

FDE extents in the #115 image are qword ELF addresses with an
exclusive end. Before this fix, frame_starts accepted bool/float
bounds (True aliased address 1), negative or wider-than-qword
bounds, and inverted extents, fabricating frames no #115 FDE can
have; non-dict entries crashed with a raw TypeError/KeyError
instead of ValueError.
"""
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import mempool_txs_record_115 as m


class ExactFde(unittest.TestCase):
    def test_genuine_extents_unchanged(self):
        frame = m.frame_starts([{'start': 0x2000, 'end': 0x2100},
                                {'start': 0x1000, 'end': 0x1100}])
        self.assertEqual(frame(0x1000), (0x1000, 0x1100))
        self.assertEqual(frame(0x20ff), (0x2000, 0x2100))
        with self.assertRaises(ValueError):
            frame(0x1100)

    def test_wrong_width_and_type_refused(self):
        bad = [
            [{'start': True, 'end': 0x1100}],
            [{'start': 0x1000, 'end': True}],
            [{'start': float(0x1000), 'end': 0x1100}],
            [{'start': '0x1000', 'end': 0x1100}],
            [{'start': -1, 'end': 0x1100}],
            [{'start': 0x1000, 'end': (1 << 64) + 1}],
            [{'start': 0x1100, 'end': 0x1000}],
            [{'start': 0x1000}],
            [(0x1000, 0x1100)],
        ]
        for fdes in bad:
            with self.subTest(fdes=fdes):
                with self.assertRaises(ValueError):
                    m.frame_starts(fdes)

    def test_wrong_va_refused(self):
        frame = m.frame_starts([{'start': 0x1000, 'end': 0x1100}])
        for va in [True, float(0x1000), -1, 1 << 64, 'x']:
            with self.subTest(va=va):
                with self.assertRaises(ValueError):
                    frame(va)


if __name__ == '__main__':
    unittest.main()
