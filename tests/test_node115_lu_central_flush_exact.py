"""Exact-shape controls for text_bytes() in tools/node115_lu_central_flush.py.

Importing the verifier is avoided: the test extracts the text_bytes()
definition via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_text_bytes():
    source = (ROOT / 'tools' / 'node115_lu_central_flush.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'text_bytes':
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_central_flush.py', 'exec'), namespace)
            return namespace['text_bytes']
    raise AssertionError('text_bytes() not found')


class TextBytesExactTests(unittest.TestCase):
    def test_text_bytes_exact_va_n_bounds(self):
        text_bytes = load_text_bytes()
        data = bytes(range(256)) * 32
        # va below 0x1000 sliced the tail and n<=0 returned bytes
        # before the fix; bool va/n aliased 1.
        for va, n in [(0x1000, 0), (0x1000, -1), (True, 1), (0x1000, True),
                      (float(0x1000), 1)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    text_bytes(data, va, n)
        for va, n in [(0, 2), (0x1000 + len(data) - 1, 2)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(ValueError, 'out of bounds'):
                    text_bytes(data, va, n)
        self.assertEqual(text_bytes(data, 0x1000, 2), b'\x00\x01')


if __name__ == '__main__':
    unittest.main()
