"""Exact-shape controls for read() in tools/node115_lu_handon.py.

Importing the verifier is avoided: the test extracts the read()
definition and the two helpers it calls via AST and supplies DATA.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_read(data):
    source = (ROOT / 'tools' / 'node115_lu_handon.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    wanted = ('_data', '_read_from', 'read')
    body = [node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted]
    if sorted(node.name for node in body) != sorted(wanted):
        raise AssertionError('read() or a helper not found')
    namespace = {'DATA': data}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'node115_lu_handon.py', 'exec'), namespace)
    return namespace['read']


class ReadExactTests(unittest.TestCase):
    def test_read_exact_va_n_bounds(self):
        data = bytes(range(256)) * 32
        read = load_read(data)
        # va below 0x1000 sliced the tail and n<=0 returned bytes
        # before the fix; bool va/n aliased 1.
        for va, n in [(0x1000, 0), (0x1000, -1), (True, 1), (0x1000, True)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    read(va, n)
        for va, n in [(0, 2), (0x1000 + len(data) - 1, 2)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(ValueError, 'out of bounds'):
                    read(va, n)
        self.assertEqual(read(0x1000, 2), b'\x00\x01')


if __name__ == '__main__':
    unittest.main()
