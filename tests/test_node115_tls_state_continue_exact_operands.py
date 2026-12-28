import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import struct

import node115_tls_state_continue as m


class _S(str):
    def strip(self, *a):
        return "0x1000..0x2000"


def _data():
    buf = bytearray(0x3000)
    # E8 rel32 at VA 0x2000 -> target 0x2100
    buf[0x1000] = 0xE8
    struct.pack_into("<i", buf, 0x1001, 0x2100 - 0x2005)
    # lea rip-relative at VA 0x2010 -> target 0x2200
    buf[0x1010:0x1013] = b"\x48\x8d\x05"
    struct.pack_into("<i", buf, 0x1013, 0x2200 - 0x2017)
    return bytes(buf)


class ExactOperands(unittest.TestCase):
    def test_malformed_refused(self):
        data = _data()
        for va in (True, 1.0, "4096", None):
            with self.assertRaises(ValueError, msg=repr(va)):
                m.va_to_off(va)
            with self.assertRaises(ValueError, msg=repr(va)):
                m.check_e8_e9(data, va, 0xE8, 0x2100)
        self.assertIsNone(m.parse_range([True, 0x2000]))
        self.assertIsNone(m.parse_range([1.0, 0x2000]))
        self.assertIsNone(m.parse_range(_S("junk")))
        self.assertIsNone(m.parse_pair(True, 0x2000))
        self.assertIsNone(m.parse_pair(1.0, 0x2000))
        with self.assertRaises(ValueError):
            m.strict_count(_S(" 1000: 90 nop"))
        with self.assertRaises(ValueError):
            m.check_e8_e9(bytearray(data), 0x2000, 0xE8, 0x2100)
        with self.assertRaises(ValueError):
            m.check_e8_e9(data, 0x2000, True, 0x2100)
        with self.assertRaises(ValueError):
            m.check_rip_ref(data, 0x2010, [0x48, 0x8D], 0x2200)
        with self.assertRaises(ValueError):
            m.raw_call_scan(data, True, 0x3000, 0x2100)
        with self.assertRaises(ValueError):
            m.raw_call_scan(data, 0x500, 0x3000, 0x2100)
        with self.assertRaises(ValueError):
            m.overlaps((True, 5), (3, 9))
        with self.assertRaises(ValueError):
            m.collect_exhibit_ranges({"exhibits": "0x1000..0x2000"})
        with self.assertRaises(ValueError):
            m.collect_exhibit_ranges({"windows": {"a": 1}})

    def test_well_formed_preserved(self):
        data = _data()
        self.assertEqual(m.va_to_off(0x2000), 0x1000)
        self.assertEqual(m.parse_range("0x1000..0x2000"), (0x1000, 0x2000))
        self.assertEqual(m.parse_range([0x1000, "2000"]), (0x1000, 0x2000))
        self.assertEqual(m.parse_pair("1000", 0x2000), (0x1000, 0x2000))
        self.assertTrue(m.check_e8_e9(data, 0x2000, 0xE8, 0x2100))
        self.assertFalse(m.check_e8_e9(data, 0x2000, 0xE8, 0x2200))
        self.assertFalse(m.check_e8_e9(data, 0x900, 0xE8, 0x2100))
        self.assertTrue(m.check_rip_ref(data, 0x2010, (0x48, 0x8D), 0x2200))
        self.assertEqual(m.raw_call_scan(data, 0x2000, 0x2100, 0x2100), (1, 0))
        self.assertTrue(m.overlaps((0, 5), (3, 9)))
        self.assertFalse(m.overlaps((0, 3), (3, 9)))
        self.assertEqual(
            m.collect_exhibit_ranges(
                {"exhibits": [{"range": "0x1000..0x2000"}]}),
            [(0x1000, 0x2000)])


if __name__ == "__main__":
    unittest.main()
