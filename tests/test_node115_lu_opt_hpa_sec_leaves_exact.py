"""Exact-shape controls for va_to_off() and range parsing in
tools/node115_lu_opt_hpa_sec_leaves.py.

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
        'node115_lu_opt_hpa_sec_leaves',
        ROOT / 'tools' / 'node115_lu_opt_hpa_sec_leaves.py')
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
    def test_range_bounds_exact_int_or_hex_str(self):
        collect_ranges = load_tool().collect_ranges
        # Bool bounds passed through unchecked before the fix (bool is
        # an int subclass) and float/None bounds crashed bare or were
        # silently dropped, so a malformed range could compare as a
        # plausible range or vanish from the disjointness check.
        for entry in [{'range': [True, 0x2000]}, {'range': [4096.9, 8192.9]},
                      {'range': [None, 0x2000]}, {'range': [0x1000, False]},
                      {'start': 4096.9, 'end': 8192},
                      {'start': None, 'end': 0x2000},
                      {'start': True, 'end': 0x2000}]:
            with self.subTest(entry=entry):
                out = []
                with self.assertRaisesRegex(ValueError, 'exact int'):
                    collect_ranges({'exhibits': [entry]}, out)
        for entry, expected in [
                ({'range': [0x1000, 0x2000]}, (0x1000, 0x2000)),
                ({'range': ['0x1000', '0x2000']}, (0x1000, 0x2000)),
                ({'range': '0x1000..0x2000'}, (0x1000, 0x2000)),
                ({'start': '0x1000', 'end': 0x2000}, (0x1000, 0x2000))]:
            out = []
            collect_ranges({'exhibits': [entry]}, out)
            self.assertEqual(out, [expected])


if __name__ == '__main__':
    unittest.main()
