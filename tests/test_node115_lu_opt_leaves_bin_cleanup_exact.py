"""Exact-shape controls for range parsing in tools/node115_lu_opt_leaves_bin_cleanup.py.

Importing the verifier is avoided: the test extracts the range
helpers via AST.
"""
"""Exact-shape controls for va_to_off() in tools/node115_lu_opt_leaves_bin_cleanup.py.

Importing the verifier is avoided: the test extracts the top-level
va_to_off() definition via AST.
"""
import ast
import re
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAMES = {'collect_ranges'}


def load_helpers():
    source = (ROOT / 'tools' / 'node115_lu_opt_leaves_bin_cleanup.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [node for node in tree.body
            if (isinstance(node, ast.FunctionDef) and node.name in NAMES)
            or (isinstance(node, ast.Assign)
                and getattr(node.targets[0], 'id', '') == 'SKIP_KEYS')]
    namespace = {'re': re}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'node115_lu_opt_leaves_bin_cleanup.py', 'exec'), namespace)
    return namespace


def load_va_to_off():
    source = (ROOT / 'tools' / 'node115_lu_opt_leaves_bin_cleanup.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == 'va_to_off':
            namespace = {'struct': struct}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_opt_leaves_bin_cleanup.py', 'exec'), namespace)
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


class RangeExactTests(unittest.TestCase):
    def test_bool_bounds_not_collected_as_ranges(self):
        collect_ranges = load_helpers()['collect_ranges']
        # Bool is an int subclass, so [True, end] and start=True were
        # collected as the plausible range (1, end) before the fix.
        for doc in [{'exhibits': [[True, 0x2000]]},
                    {'exhibits': [[0x1000, False]]},
                    {'exhibits': [{'start': True, 'end': 0x2000}]},
                    {'exhibits': [{'start': 0x1000, 'end': False}]}]:
            with self.subTest(doc=doc):
                out = []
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
