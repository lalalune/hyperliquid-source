"""Exact-shape controls for va_to_off() in tools/node115_lu_opt_hpa_leaves_bin_tails.py.

Importing the verifier is avoided: the test extracts the top-level
va_to_off() definition via AST.
"""
import ast
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_va_to_off():
    source = (ROOT / 'tools' / 'node115_lu_opt_hpa_leaves_bin_tails.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == 'va_to_off':
            namespace = {'struct': struct}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_opt_hpa_leaves_bin_tails.py', 'exec'), namespace)
            return namespace['va_to_off']
    raise AssertionError('va_to_off() not found')


def make_data():
    data = bytearray(512)
    struct.pack_into('<Q', data, 0x20, 64)    # e_phoff
    struct.pack_into('<H', data, 0x36, 56)    # e_phentsize
    struct.pack_into('<H', data, 0x38, 1)     # e_phnum
    struct.pack_into('<IIQQQQQQ', data, 64,
                     1, 5, 0x1000, 0x400000, 0x400000, 0x10000, 0x10000, 0x1000)
    return bytes(data)


class VaToOffExactTests(unittest.TestCase):
    def test_va_to_off_exact_int_va(self):
        va_to_off = load_va_to_off()
        data = make_data()
        # A float va in range returned a float offset before the
        # fix; bool va silently fell through to None.
        for va in [True, float(0x400010), '0x400010', None]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    va_to_off(data, va)
        self.assertEqual(va_to_off(data, 0x400010), 0x1010)
        self.assertIsNone(va_to_off(data, 0))


if __name__ == '__main__':
    unittest.main()
