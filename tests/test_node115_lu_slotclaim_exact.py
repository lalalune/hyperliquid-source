"""Exact-shape controls for read_at() in tools/node115_lu_slotclaim.py.

The test used to AST-extract read_at() alone; read_at() now validates its
image through module helpers (_data), so the module is imported.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_tool():
    """Import the verifier (main() runs only under __main__) so its
    read helpers are the ones the function under test calls."""
    spec = importlib.util.spec_from_file_location(
        'node115_lu_slotclaim_under_test', ROOT / 'tools' / 'node115_lu_slotclaim.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ExactTest(unittest.TestCase):
    def test_exact_int_va_and_n(self):
        f = load_tool().read_at
        data = bytes(range(256)) * 20
        self.assertEqual(f(data, 0x1000, 4), data[0:4])
        for va, n in ((True, 4), (4096.0, 4), ("4096", 4), (None, 4),
                      (0x1000, True), (0x1000, 4.0), (0x1000, "4"), (0x1000, -1)):
            with self.assertRaises(TypeError):
                f(data, va, n)
        # n <= 0 is refused with the type errors (positive int n).
        for va, n in ((0, 4), (0xFFF, 4), (-1, 4)):
            with self.assertRaises(ValueError):
                f(data, va, n)

if __name__ == "__main__":
    unittest.main()
