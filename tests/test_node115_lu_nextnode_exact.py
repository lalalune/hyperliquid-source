"""Exact-shape controls for read_at() in tools/node115_lu_nextnode.py.

read_at() checks its image through the module's own helpers, so the whole
module is loaded; its verifier runs only under __main__.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_read_at():
    spec = importlib.util.spec_from_file_location(
        'node115_lu_nextnode', ROOT / 'tools' / 'node115_lu_nextnode.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.read_at


class ReadAtExactTests(unittest.TestCase):
    def test_read_at_exact_va_n_bounds(self):
        read_at = load_read_at()
        data = bytes(range(256)) * 32
        # va below 0x1000 sliced the tail and n<=0 returned bytes
        # before the fix; bool va/n/base aliased 1.
        for va, n in [(0x1000, 0), (0x1000, -1), (True, 1), (0x1000, True)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    read_at(data, va, n, 0x1000)
        for va, n in [(0, 2), (0x1000 + len(data) - 1, 2)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(ValueError, 'out of bounds'):
                    read_at(data, va, n, 0x1000)
        self.assertEqual(read_at(data, 0x1000, 2, 0x1000), b'\x00\x01')


if __name__ == '__main__':
    unittest.main()
