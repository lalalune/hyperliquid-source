"""Exact-shape controls for toff() in tools/node115_lu_miss_caller_10site_threewalk.py.

Importing the verifier is avoided: the test extracts the top-level
toff() definition via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_toff():
    source = (ROOT / 'tools' / 'node115_lu_miss_caller_10site_threewalk.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == 'toff':
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_miss_caller_10site_threewalk.py', 'exec'), namespace)
            return namespace['toff']
    raise AssertionError('toff() not found')


class ToffExactTests(unittest.TestCase):
    def test_toff_exact_int_va(self):
        toff = load_toff()
        # Bool/below-base va returned a negative offset before the
        # fix (slices wrap from the end); float va returned float.
        for va in [True, float(0x1010), '0x1010', None]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    toff(va)
        with self.assertRaisesRegex(ValueError, 'below .text base'):
            toff(0x500)
        self.assertEqual(toff(0x1000), 0)
        self.assertEqual(toff(0x1010), 0x10)


if __name__ == '__main__':
    unittest.main()
