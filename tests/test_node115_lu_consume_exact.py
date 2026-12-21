"""Exact-shape controls for off() in tools/node115_lu_consume.py.

Importing the verifier is avoided: the test extracts the off()
definition via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_off():
    source = (ROOT / 'tools' / 'node115_lu_consume.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'off':
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_consume.py', 'exec'), namespace)
            return namespace['off']
    raise AssertionError('off() not found')


class ConsumeOffExactTests(unittest.TestCase):
    def test_off_exact_va(self):
        off = load_off()
        # va below 0x1000 gave a negative offset (tail slice) and
        # bool va aliased 1 before the fix.
        for va in [True, 4096.0, '0x1000', None]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    off(va)
        for va in [0, 0x800, 0xFFF]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(ValueError, 'below 0x1000'):
                    off(va)
        self.assertEqual(off(0x1000), 0)
        self.assertEqual(off(0x2000), 0x1000)


if __name__ == '__main__':
    unittest.main()
