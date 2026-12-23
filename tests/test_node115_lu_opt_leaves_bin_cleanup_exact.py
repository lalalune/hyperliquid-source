"""Exercise the live #115 opt_leaves_bin_cleanup ELF and range parsers."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from node115_lu_opt_leaves_bin_cleanup import collect_ranges, va_to_off  # noqa: E402


def make_data():
    data = bytearray(0x11000)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into('<Q', data, 0x20, 64)    # e_phoff
    struct.pack_into('<H', data, 0x36, 56)    # e_phentsize
    struct.pack_into('<H', data, 0x38, 1)     # e_phnum
    struct.pack_into('<IIQQQQQQ', data, 64,
                     1, 5, 0x1000, 0x400000, 0x400000, 0x10000, 0x10000, 0x1000)
    return bytes(data)


class VaToOffExactTests(unittest.TestCase):
    def test_va_to_off_exact_int_va(self):
        data = make_data()
        # A float va in range returned a float offset before the
        # fix; bool va silently fell through to None.
        for va in [True, float(0x400010), '0x400010', None]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    va_to_off(data, va)
        self.assertEqual(va_to_off(data, 0x400010), 0x1010)
        self.assertIsNone(va_to_off(data, 0))
        self.assertEqual(va_to_off(data, 0x40ffff), len(data) - 1)
        self.assertIsNone(va_to_off(data, 0x410000))
        with self.assertRaisesRegex(ValueError, "ELF image"):
            va_to_off(bytes(len(data)), 0x400010)
        with self.assertRaisesRegex(ValueError, "segment span"):
            va_to_off(data[:-1], 0x400010)
        with self.assertRaisesRegex(ValueError, "outside u64"):
            va_to_off(data, 1 << 64)


class RangeExactTests(unittest.TestCase):
    def test_bool_bounds_not_collected_as_ranges(self):
        # Bool is an int subclass, so [True, end] and start=True were
        # collected as the plausible range (1, end) before the fix.
        for doc in [{'exhibits': [[True, 0x2000]]},
                    {'exhibits': [[0x1000, False]]}]:
            with self.subTest(doc=doc):
                out = []
                collect_ranges(doc, out)
                self.assertEqual(out, [])
        # Explicit start/end entries are claimed windows. A malformed
        # bound must stop the scan before any such range is recorded.
        for doc in [{'exhibits': [{'start': True, 'end': 0x2000}]},
                    {'exhibits': [{'start': 0x1000, 'end': False}]}]:
            with self.subTest(doc=doc):
                out = []
                with self.assertRaisesRegex(ValueError, 'exact int'):
                    collect_ranges(doc, out)
                self.assertEqual(out, [])
        for doc, expected in [
                ({'exhibits': [[0x1000, 0x2000]]}, (0x1000, 0x2000)),
                ({'exhibits': [{'start': 0x1000, 'end': 0x2000}]},
                 (0x1000, 0x2000)),
                ({'exhibits': [{'range': '0x1000..0x2000'}]},
                 (0x1000, 0x2000))]:
            out = []
            collect_ranges(doc, out)
            self.assertEqual(out, [expected])


if __name__ == '__main__':
    unittest.main()
