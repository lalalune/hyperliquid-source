"""Exact-shape controls for check() in tools/node115_lu_merge_callers.py.

The verifier script runs at import time, so the test extracts only the
check() definition via AST instead of importing the module.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_check():
    source = (ROOT / 'tools' / 'node115_lu_merge_callers.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == 'check':
            namespace = {'FAILURES': []}
            exec(compile(ast.Module(body=[node], type_ignores=[]), 'node115_lu_merge_callers.py', 'exec'), namespace)
            return namespace['check'], namespace
    raise AssertionError('check() not found')


class CheckExactTests(unittest.TestCase):
    def test_check_exact_bool_and_str_name(self):
        check, ns = load_check()
        for cond in (1, 0, 'false', '', None, [1]):
            with self.subTest(cond=cond):
                with self.assertRaisesRegex(TypeError, 'exact bool'):
                    check('fact', cond)
        for bad_name in (123, b'fact', None):
            with self.subTest(name=bad_name):
                with self.assertRaisesRegex(TypeError, 'exact str'):
                    check(bad_name, True)
        self.assertEqual(ns['FAILURES'], [])
        check('fact', True)
        check('fact', True, 123)  # detail/extra is intentionally heterogeneous
        self.assertEqual(ns['FAILURES'], [])
        check('fact', False, 'detail')
        self.assertEqual(ns['FAILURES'], ['fact'])


if __name__ == '__main__':
    unittest.main()
