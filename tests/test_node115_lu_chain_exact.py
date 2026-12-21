"""Exact-shape controls for read() in tools/node115_lu_chain.py.

Importing the verifier is avoided: the test extracts the read()
definition via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_read(data):
    source = (ROOT / 'tools' / 'node115_lu_chain.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'read':
            namespace = {'DATA': data} if 'read' == 'read' else {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_chain.py', 'exec'), namespace)
            return namespace['read']
    raise AssertionError('read() not found')


class ChainReadExactTests(unittest.TestCase):
    def test_read_exact_va_n_bounds(self):
        data = bytes(range(256)) * 32
        read = load_read(data)
        for va, n in [(True, 1), (4096.0, 1), ('0x1000', 1), (None, 1),
                      (0x1000, True), (0x1000, 0), (0x1000, -1)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    read(va, n)
        for va, n in [(0, 2), (0x800, 2), (0x1000 + len(data) - 1, 2)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(ValueError, 'out of bounds'):
                    read(va, n)
        self.assertEqual(read(0x1000, 2), b'\x00\x01')
        self.assertEqual(read(0x1000 + len(data) - 2, 2), data[-2:])


if __name__ == '__main__':
    unittest.main()
