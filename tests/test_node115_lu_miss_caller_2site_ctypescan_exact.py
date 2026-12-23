"""Exact-shape controls for toff() and range parsing in tools/node115_lu_miss_caller_2site_ctypescan.py.

The functions call module helpers, so the module is imported; its main()
runs only under __main__.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_tool():
    spec = importlib.util.spec_from_file_location(
        'node115_lu_miss_caller_2site_ctypescan_under_test', ROOT / 'tools' / 'node115_lu_miss_caller_2site_ctypescan.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ToffExactTests(unittest.TestCase):
    def test_toff_exact_int_va(self):
        toff = load_tool().toff
        # Bool/below-base va returned a negative offset before the
        # fix (slices wrap from the end); float va returned float.
        for va in [True, float(0x1010), '0x1010', None]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    toff(va)
        with self.assertRaisesRegex(ValueError, 'below .text base'):
            toff(0x500)
        self.assertEqual(toff(0x1000), 0)
        self.assertEqual(toff(0x1010), 0x10)


class RangeExactTests(unittest.TestCase):
    def test_range_bounds_exact_int_or_hex_str(self):
        collect_ranges = load_tool().collect_ranges
        for entry in [{'range': [True, 0x2000]}, {'range': [4096.9, 8192]},
                      {'range': [None, 0x2000]}, {'range': [0x1000, False]}]:
            with self.subTest(entry=entry):
                out, skipped = [], []
                collect_ranges({'exhibits': [entry]}, out, skipped)
                self.assertEqual(out, [])
                self.assertEqual(skipped, [('range', 'bad-range')])
        # start/end pairs keep the existing skipped-on-error path,
        # but a bool/float bound must not be collected as an int.
        for entry in [{'start': True, 'end': 0x2000},
                      {'start': 4096.9, 'end': 8192},
                      {'start': None, 'end': 0x2000}]:
            with self.subTest(entry=entry):
                out, skipped = [], []
                collect_ranges({'exhibits': [entry]}, out, skipped)
                self.assertEqual(out, [])
                self.assertEqual(skipped, [('start', 'end')])
        for entry, expected in [
                ({'range': ['0x1000', '0x2000']}, (0x1000, 0x2000)),
                ({'range': '0x1000..0x2000'}, (0x1000, 0x2000)),
                ({'range': [0x1000, 0x2000]}, (0x1000, 0x2000)),
                ({'start': '0x1000', 'end': 0x2000}, (0x1000, 0x2000))]:
            out, skipped = [], []
            collect_ranges({'exhibits': [entry]}, out, skipped)
            self.assertEqual(out, [expected])

    def test_integer_fde_range_is_a_size_not_a_claim(self):
        out, skipped = [], []
        load_tool().collect_ranges({'windows': [{'fde_range': 885}]}, out, skipped)
        self.assertEqual((out, skipped), ([], []))


if __name__ == '__main__':
    unittest.main()
