"""Exact-shape controls for off() in tools/node115_lu_handoff.py.

Importing the verifier is avoided: the test extracts the top-level
off() definition via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_off():
    source = (ROOT / 'tools' / 'node115_lu_handoff.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == 'off':
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_handoff.py', 'exec'), namespace)
            return namespace['off']
    raise AssertionError('off() not found')


class OffExactTests(unittest.TestCase):
    def test_off_exact_int_va(self):
        off = load_off()
        # Bool/below-base va returned a negative offset before the
        # fix (slices wrap from the end); float va returned float.
        for va in [True, float(0x1010), '0x1010', None]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    off(va)
        with self.assertRaisesRegex(ValueError, 'below .text base'):
            off(0x500)
        self.assertEqual(off(0x1000), 0)
        self.assertEqual(off(0x1010), 0x10)


if __name__ == '__main__':
    unittest.main()
