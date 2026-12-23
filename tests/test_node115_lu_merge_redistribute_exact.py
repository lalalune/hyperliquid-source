"""Exact-shape controls for va_bytes() in tools/node115_lu_merge_redistribute.py.

Importing the verifier is avoided: the test extracts the nested
va_bytes() definition via AST and binds it to a scratch image.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = bytes(range(256)) * 64


def load_va_bytes():
    source = (ROOT / 'tools' / 'node115_lu_merge_redistribute.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'va_bytes':
            namespace = {'data': DATA}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_merge_redistribute.py', 'exec'), namespace)
            return namespace['va_bytes']
    raise AssertionError('va_bytes() not found')


class VaBytesExactTests(unittest.TestCase):
    def test_va_bytes_exact_int_va_and_n(self):
        va_bytes = load_va_bytes()
        # Bool/below-base va wrapped to the file tail before the fix;
        # negative n and past-EOF ranges returned wrong/truncated bytes.
        for va, n in [(True, 4), (float(0x1010), 4), ('0x1010', 4),
                      (0x1010, True), (0x1010, 4.0), (0x1010, None)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(TypeError, 'exact int'):
                    va_bytes(va, n)
        with self.assertRaisesRegex(ValueError, 'below .text base'):
            va_bytes(0x500, 4)
        with self.assertRaisesRegex(ValueError, 'positive'):
            va_bytes(0x1010, -4)
        with self.assertRaisesRegex(ValueError, 'past end'):
            va_bytes(0x1000 + len(DATA) - 2, 16)
        self.assertEqual(va_bytes(0x1000, 4), DATA[:4])
        self.assertEqual(va_bytes(0x1010, 4), DATA[0x10:0x14])


if __name__ == '__main__':
    unittest.main()
