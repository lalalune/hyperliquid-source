"""Exact-shape controls for va_to_off() in tools/node115_lu_classsearch.py.

Importing the verifier is avoided: the test extracts the va_to_off()
definition via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_va_to_off():
    source = (ROOT / 'tools' / 'node115_lu_classsearch.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'va_to_off':
            namespace = {'DATA': data} if 'va_to_off' == 'read' else {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_classsearch.py', 'exec'), namespace)
            return namespace['va_to_off']
    raise AssertionError('va_to_off() not found')


class ClasssearchVaToOffExactTests(unittest.TestCase):
    def test_va_to_off_exact_va(self):
        va_to_off = load_va_to_off()
        for va in [True, 4096.0, '0x1000', None]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    va_to_off(b'', va)
        for va in [0, 0x800, 0xFFF]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(ValueError, 'below 0x1000'):
                    va_to_off(b'', va)
        self.assertEqual(va_to_off(b'', 0x1000), 0)
        self.assertEqual(va_to_off(b'', 0x2000), 0x1000)


if __name__ == '__main__':
    unittest.main()
