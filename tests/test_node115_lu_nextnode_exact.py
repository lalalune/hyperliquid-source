"""Exact-shape controls for read_at() in tools/node115_lu_nextnode.py.

Importing the verifier is avoided: the test extracts the read_at()
definition via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_read_at():
    source = (ROOT / 'tools' / 'node115_lu_nextnode.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'read_at':
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_nextnode.py', 'exec'), namespace)
            return namespace['read_at']
    raise AssertionError('read_at() not found')


class ReadAtExactTests(unittest.TestCase):
    def test_read_at_exact_va_n_bounds(self):
        read_at = load_read_at()
        data = bytes(range(256)) * 32
        # va below 0x1000 sliced the tail and n<=0 returned bytes
        # before the fix; bool va/n/base aliased 1.
        for va, n in [(0x1000, 0), (0x1000, -1), (True, 1), (0x1000, True)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    read_at(data, va, n, 0x1000)
        for va, n in [(0, 2), (0x1000 + len(data) - 1, 2)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(ValueError, 'out of bounds'):
                    read_at(data, va, n, 0x1000)
        self.assertEqual(read_at(data, 0x1000, 2, 0x1000), b'\x00\x01')


if __name__ == '__main__':
    unittest.main()
