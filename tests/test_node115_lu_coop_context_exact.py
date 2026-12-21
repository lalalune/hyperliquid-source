"""Exact-shape controls for va_to_off() in tools/node115_lu_coop_context.py.

Importing the verifier is avoided: the test extracts the nested
va_to_off() definition via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_va_to_off():
    source = (ROOT / 'tools' / 'node115_lu_coop_context.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'va_to_off':
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_coop_context.py', 'exec'), namespace)
            return namespace['va_to_off']
    raise AssertionError('va_to_off() not found')


class VaToOffExactTests(unittest.TestCase):
    def test_va_to_off_exact_int_va(self):
        va_to_off = load_va_to_off()
        # A float va in range returned a float offset before the
        # fix; bool va silently fell through to None.
        for va in [True, float(0x430400), '0x430400', None]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    va_to_off(va)
        self.assertEqual(va_to_off(0x430400), 0x430400)
        self.assertIsNone(va_to_off(0))


if __name__ == '__main__':
    unittest.main()
