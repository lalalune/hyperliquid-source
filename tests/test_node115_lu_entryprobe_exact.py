"""Exact-shape controls for check() in tools/node115_lu_entryprobe.py.

The verifier script runs at import time, so the test extracts only the
check() definition via AST instead of importing the module.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_check():
    source = (ROOT / 'tools' / 'node115_lu_entryprobe.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == 'check':
            namespace = {'failures': []}
            exec(compile(ast.Module(body=[node], type_ignores=[]), 'node115_lu_entryprobe.py', 'exec'), namespace)
            return namespace['check'], namespace['failures']
    raise AssertionError('check() not found')


class CheckExactTests(unittest.TestCase):
    def test_check_exact_bool_and_str(self):
        check, failures = load_check()
        for cond in (1, 0, 'false', '', None, [1]):
            with self.subTest(cond=cond):
                with self.assertRaisesRegex(TypeError, 'exact bool'):
                    check('fact', cond)
        for name, detail in ((123, ''), ('fact', 123), (b'fact', ''), ('fact', b'x')):
            with self.subTest(name=name, detail=detail):
                with self.assertRaisesRegex(TypeError, 'exact str'):
                    check(name, True, detail)
        check('fact', True)
        self.assertEqual(failures, [])
        check('fact', False, 'detail')
        self.assertEqual(failures, ['fact'])

    def test_check_lone_surrogate_refused(self):
        check, failures = load_check()
        # Exact str, but not UTF-8 encodable: print() would die with
        # UnicodeEncodeError before the failure is recorded.
        for name, detail in (('bad\ud800', ''), ('fact', 'bad\udfff')):
            with self.subTest(detail=detail.encode('unicode_escape')):
                with self.assertRaisesRegex(TypeError, 'exact str'):
                    check(name, False, detail)
        self.assertEqual(failures, [])
        check('café', False, 'détail')
        self.assertEqual(failures, ['café'])


if __name__ == '__main__':
    unittest.main()
