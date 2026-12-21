"""Exact-shape controls for text_off() in tools/node115_lu_descbuild.py.

Importing the verifier is avoided: the test extracts the text_off()
definition via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_text_off():
    source = (ROOT / 'tools' / 'node115_lu_descbuild.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'text_off':
            namespace = {'DATA': data} if 'text_off' == 'read' else {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_descbuild.py', 'exec'), namespace)
            return namespace['text_off']
    raise AssertionError('text_off() not found')


class DescbuildTextOffExactTests(unittest.TestCase):
    def test_text_off_exact_va(self):
        text_off = load_text_off()
        for va in [True, 4096.0, '0x1000', None]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    text_off(va)
        for va in [0, 0x800, 0xFFF]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(ValueError, 'below 0x1000'):
                    text_off(va)
        self.assertEqual(text_off(0x1000), 0)
        self.assertEqual(text_off(0x2000), 0x1000)


if __name__ == '__main__':
    unittest.main()
