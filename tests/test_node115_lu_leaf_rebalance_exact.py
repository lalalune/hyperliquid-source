"""Exact-shape controls for address reads in tools/node115_lu_leaf_rebalance.py.

The verifier slices the image at _mapped_offset(), which replaced its nested
va_bytes().  It runs its checks only under __main__, so the test imports it.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = bytes(range(256)) * 64


def load_tool():
    spec = importlib.util.spec_from_file_location(
        'node115_lu_leaf_rebalance',
        ROOT / 'tools' / 'node115_lu_leaf_rebalance.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class VaBytesExactTests(unittest.TestCase):
    def test_va_bytes_exact_int_va_and_n(self):
        tool = load_tool()
        # One section over the whole scratch image at the .text mapping.
        sections = {'.text': (0, 1, 0x1000, 0, len(DATA), 0)}

        def va_bytes(va, n):
            offset = tool._mapped_offset(sections, va, n, 0x1000, 'scratch')
            return DATA[offset:offset + n]

        # Bool/below-base va wrapped to the file tail before the fix;
        # negative n and past-EOF ranges returned wrong/truncated bytes.
        for va, n in [(True, 4), (float(0x1010), 4), ('0x1010', 4),
                      (0x1010, True), (0x1010, 4.0), (0x1010, None),
                      (0x1010, -4), (0x1010, 0)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(ValueError, 'exact int'):
                    va_bytes(va, n)
        for va, n in [(0x500, 4), (0x1000 + len(DATA) - 2, 16)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(ValueError, 'in no section'):
                    va_bytes(va, n)
        self.assertEqual(va_bytes(0x1000, 4), DATA[:4])
        self.assertEqual(va_bytes(0x1010, 4), DATA[0x10:0x14])


if __name__ == '__main__':
    unittest.main()
