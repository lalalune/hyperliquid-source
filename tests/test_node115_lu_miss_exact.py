"""Exact-shape controls for read_va() in tools/node115_lu_miss.py.

Importing the verifier is avoided: the test extracts the read_va()
definition via AST and points its BIN global at a temp file.
"""
import ast
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_read_va(bin_path):
    source = (ROOT / 'tools' / 'node115_lu_miss.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'read_va':
            namespace = {'BIN': bin_path}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_miss.py', 'exec'), namespace)
            return namespace['read_va']
    raise AssertionError('read_va() not found')


class ReadVaExactTests(unittest.TestCase):
    def test_read_va_exact_va_n_bounds(self):
        data = bytes(range(256)) * 32
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(data)
            bin_path = f.name
        read_va = load_read_va(bin_path)
        # n<0 read to EOF and n==0 returned empty before the fix;
        # bool n aliased 1.
        for va, n in [(0x1000, 0), (0x1000, -1), (True, 1), (0x1000, True)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    read_va(va, n)
        with self.assertRaisesRegex(ValueError, 'below 0x1000'):
            read_va(0, 2)
        with self.assertRaisesRegex(ValueError, 'out of bounds'):
            read_va(0x1000 + len(data) - 1, 2)
        self.assertEqual(read_va(0x1000, 2), b'\x00\x01')


if __name__ == '__main__':
    unittest.main()
