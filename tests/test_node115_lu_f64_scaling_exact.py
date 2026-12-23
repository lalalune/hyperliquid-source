"""Exact-shape controls for _va_to_offset() in tools/node115_lu_f64_scaling.py.

Importing the verifier is avoided: the test extracts the top-level
_va_to_offset() definition via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECS = [{'type': 1, 'address': 0x1000, 'size': 0x100, 'offset': 0x200}]


def load_va_to_offset():
    source = (ROOT / 'tools' / 'node115_lu_f64_scaling.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_va_to_offset':
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_f64_scaling.py', 'exec'), namespace)
            return namespace['_va_to_offset']
    raise AssertionError('_va_to_offset() not found')


class VaToOffsetExactTests(unittest.TestCase):
    def test_va_to_offset_exact_int_va(self):
        va_to_offset = load_va_to_offset()
        # Float va inside a section returned a float offset before
        # the fix; float va outside masked the mapping error with a
        # format-spec ValueError from the {va:#x} error path.
        for va in [True, float(0x1010), float(0x9999), '0x1010', None]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    va_to_offset(b'', SECS, va)
        with self.assertRaisesRegex(ValueError, 'No file mapping'):
            va_to_offset(b'', SECS, 0x9999)
        self.assertEqual(va_to_offset(b'', SECS, 0x1000), 0x200)
        self.assertEqual(va_to_offset(b'', SECS, 0x1010), 0x210)


if __name__ == '__main__':
    unittest.main()
