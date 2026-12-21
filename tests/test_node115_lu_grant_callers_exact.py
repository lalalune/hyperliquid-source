"""Exact-shape controls for _expect() in tools/node115_lu_grant_callers.py.

Importing the verifier is avoided: the test extracts the _expect()
definition via AST and supplies the TEXT_OFF name it closes over.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_expect():
    source = (ROOT / 'tools' / 'node115_lu_grant_callers.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == '_expect':
            namespace = {'TEXT_OFF': lambda va: va - 0x1000}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_grant_callers.py', 'exec'), namespace)
            return namespace['_expect']
    raise AssertionError('_expect() not found')


class ExpectExactTests(unittest.TestCase):
    def test_expect_exact_va_want_message(self):
        expect = load_expect()
        data = bytes(range(256)) * 32
        # Empty want passed vacuously before the fix.
        for args in [(0x1000, b'', 'm'), (0x1000, 'ab', 'm'),
                     (True, b'\x00', 'm'), (0x1000, b'\x00', 123)]:
            with self.subTest(args=args):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    expect(data, *args)
        expect(data, 0x1000, b'\x00', 'm')
        with self.assertRaisesRegex(ValueError, 'has 00, want 01'):
            expect(data, 0x1000, b'\x01', 'm')


if __name__ == '__main__':
    unittest.main()
