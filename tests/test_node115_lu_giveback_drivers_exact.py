"""Exact-shape controls for check() in tools/node115_lu_giveback_drivers.py.

Importing the verifier is avoided: the test extracts the check()
definition via AST and supplies the FAILURES name it closes over.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_check():
    source = (ROOT / 'tools' / 'node115_lu_giveback_drivers.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'check':
            namespace = {'FAILURES': []}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_giveback_drivers.py', 'exec'), namespace)
            return namespace['check'], namespace['FAILURES']
    raise AssertionError('check() not found')


class CheckExactTests(unittest.TestCase):
    def test_check_exact_name_ok(self):
        check, failures = load_check()
        # Truthy spellings passed as the checked fact before the fix.
        for bad_ok in (1, 'false', 0, None, []):
            with self.subTest(ok=bad_ok):
                with self.assertRaisesRegex(TypeError, 'exact str'):
                    check('fact', bad_ok)
        for bad_name in (123, None, b'fact'):
            with self.subTest(name=bad_name):
                with self.assertRaisesRegex(TypeError, 'exact str'):
                    check(bad_name, True)
        for bad_detail in (123, None, ['x']):
            with self.subTest(detail=bad_detail):
                with self.assertRaisesRegex(TypeError, 'exact str'):
                    check('fact', True, bad_detail)
        self.assertEqual(failures, [])
        check('fact', True)

        check('fact', False, 'detail')
        self.assertEqual(failures, ['fact'])


if __name__ == '__main__':
    unittest.main()
