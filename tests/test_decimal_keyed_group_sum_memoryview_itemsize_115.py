#!/usr/bin/env python3
"""Wide-element memoryview key text in decimal-keyed-group-sum (#115).

The getter at 0x5eee310 parses its decimal key view through the
parser callee at 0x61d0df0, a (ptr, len) byte view. A memoryview
over wider elements (e.g. array('H')) reinterprets its storage as
digit bytes -- array('H', [0x3231]) spells b"12" little-endian --
so it must be refused like the sibling models of the same parser
callee (decimal_index_group_count_115,
decimal_index_group_ratio_115) already refuse it, instead of
parsing a key nobody supplied as bytes and summing its group.
"""
import array
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import decimal_keyed_group_sum_115 as m  # noqa: E402


class WideMemoryviewKeyTest(unittest.TestCase):
    def test_wide_memoryview_refused_by_parser(self):
        wide = memoryview(array.array("H", [0x3231]))  # storage b"12"
        self.assertEqual(wide.itemsize, 2)
        with self.assertRaises(TypeError):
            m.parse_decimal_u64(wide)

    def test_wide_memoryview_does_not_sum_group(self):
        wide = memoryview(array.array("H", [0x3231]))
        with self.assertRaises(TypeError):
            m.keyed_group_sum(wide, 1, [[(12, 777)]])

    def test_byte_width_inputs_still_parse_and_sum(self):
        self.assertEqual(m.parse_decimal_u64(b"12"), (True, 12, b""))
        self.assertEqual(
            m.parse_decimal_u64(memoryview(b"12")), (True, 12, b""))
        self.assertEqual(
            m.parse_decimal_u64(bytearray(b"12")), (True, 12, b""))
        self.assertEqual(
            m.keyed_group_sum(b"12", 1, [[(12, 777), (3, 1)]]),
            (True, 777))


if __name__ == "__main__":
    unittest.main()
