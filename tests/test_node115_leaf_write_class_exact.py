"""Exact-shape controls for check() in tools/node115_leaf_write_class.py.

The verifier script runs at import time, so the test extracts only the
check() definition via AST instead of importing the module.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_check():
    source = (ROOT / 'tools' / 'node115_leaf_write_class.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == 'check':
            namespace = {'ok': True, 'npass': 0}
            exec(compile(ast.Module(body=[node], type_ignores=[]), 'node115_leaf_write_class.py', 'exec'), namespace)
            return namespace['check'], namespace
    raise AssertionError('check() not found')


class CheckExactTests(unittest.TestCase):
    def test_check_exact_bool_and_str(self):
        check, ns = load_check()
        for cond in (1, 0, 'false', '', None, [1]):
            with self.subTest(cond=cond):
                with self.assertRaisesRegex(TypeError, 'exact bool'):
                    check('fact', cond)
        for name, detail in ((123, ''), ('fact', 123), (b'fact', ''), ('fact', b'x')):
            with self.subTest(name=name, detail=detail):
                with self.assertRaisesRegex(TypeError, 'exact str'):
                    check(name, True, detail)
        check('fact', True)
        self.assertTrue(ns['ok'])
        check('fact', False, 'detail')
        self.assertFalse(ns['ok'])


if __name__ == '__main__':
    unittest.main()
