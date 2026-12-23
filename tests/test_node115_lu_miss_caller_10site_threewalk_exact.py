"""Exact-shape controls for toff() in tools/node115_lu_miss_caller_10site_threewalk.py.

The functions call module helpers, so the module is imported; its main()
runs only under __main__.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_tool():
    spec = importlib.util.spec_from_file_location(
        'node115_lu_miss_caller_10site_threewalk_under_test', ROOT / 'tools' / 'node115_lu_miss_caller_10site_threewalk.py')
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


if __name__ == '__main__':
    unittest.main()
