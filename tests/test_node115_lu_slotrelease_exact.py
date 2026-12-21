"""Exact-shape controls for text_off() in tools/node115_lu_slotrelease.py.

Importing the verifier is avoided: the test extracts text_off() via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_text_off():
    source = (ROOT / 'tools' / 'node115_lu_slotrelease.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == 'text_off':
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_slotrelease.py', 'exec'), namespace)
            return namespace['text_off']
    raise AssertionError('text_off() not found')


class TextOffExactTests(unittest.TestCase):
    def test_text_off_exact_int_va(self):
        text_off = load_text_off()
        # True/0/0xFFF previously gave negative tail indexes (-4095/-4096/-1).
        for bad in (True, 4096.0, '0x1000', None):
            with self.subTest(va=bad):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    text_off(bad)
        for bad in (0, 0xFFF, -1):
            with self.subTest(va=bad):
                with self.assertRaisesRegex(ValueError, 'va >= 0x1000'):
                    text_off(bad)
        self.assertEqual(text_off(0x1000), 0)
        self.assertEqual(text_off(0x63B0780), 0x63B0780 - 0x1000)


if __name__ == '__main__':
    unittest.main()
