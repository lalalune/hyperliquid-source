"""Exact-shape controls for va_to_off() and range parsing in
tools/node115_lu_opt_leaves_bin_cleanup.py.

The verifier runs its checks only under __main__, so the test imports it
and calls the functions together with the module validators they use.
"""
import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_tool():
    spec = importlib.util.spec_from_file_location(
        'node115_lu_opt_leaves_bin_cleanup',
        ROOT / 'tools' / 'node115_lu_opt_leaves_bin_cleanup.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_data():
    data = bytearray(0x2000)
    data[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<Q', data, 0x20, 64)    # e_phoff
    struct.pack_into('<H', data, 0x36, 56)    # e_phentsize
    struct.pack_into('<H', data, 0x38, 1)     # e_phnum
    struct.pack_into('<IIQQQQQQ', data, 64,
                     1, 5, 0x1000, 0x400000, 0x400000, 0x1000, 0x1000, 0x1000)
    return bytes(data)


class VaToOffExactTests(unittest.TestCase):
    def test_va_to_off_exact_int_va(self):
        va_to_off = load_tool().va_to_off
        data = make_data()
        # A float va in range returned a float offset before the
        # fix; bool va silently fell through to None.
        for va in [True, float(0x400010), '0x400010', None]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    va_to_off(data, va)
        self.assertEqual(va_to_off(data, 0x400010), 0x1010)
        self.assertIsNone(va_to_off(data, 0))


class RangeExactTests(unittest.TestCase):
    def test_bool_bounds_not_collected_as_ranges(self):
        collect_ranges = load_tool().collect_ranges
        # Bool is an int subclass, so [True, end] and start=True were
        # collected as the plausible range (1, end) before the fix.  A
        # bare list with a bool is no range; a named bound is refused.
        for doc in [{'exhibits': [[True, 0x2000]]},
                    {'exhibits': [[0x1000, False]]}]:
            with self.subTest(doc=doc):
                out = []
                collect_ranges(doc, out)
                self.assertEqual(out, [])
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
