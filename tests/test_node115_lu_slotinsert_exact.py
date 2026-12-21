"""Exact-shape controls for nested check() in tools/node115_lu_slotinsert.py.

The verifier runs main() only under __main__, but importing it is avoided:
the test extracts the nested check() definition via AST and supplies the
data/va_to_off/fail names it closes over in main().
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_check():
    source = (ROOT / 'tools' / 'node115_lu_slotinsert.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'check':
            fails = []

            def fail(msg):
                fails.append(msg)
                raise SystemExit(msg)

            namespace = {
                'data': b'\xf3\x0f\x1e\xfa' + b'\x00' * 16,
                'va_to_off': lambda va: va - 0x1000,
                'fail': fail,
            }
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_slotinsert.py', 'exec'), namespace)
            return namespace['check'], fails
    raise AssertionError('check() not found')


class CheckExactTests(unittest.TestCase):
    def test_check_exact_va_want_label(self):
        check, fails = load_check()
        # Empty want passed vacuously at any va before the fix.
        with self.assertRaisesRegex(TypeError, 'non-empty exact bytes'):
            check(0x9999, b'', 'empty')
        for bad_want in ('f30f', bytearray(b'\xf3'), None):
            with self.subTest(want=bad_want):
                with self.assertRaisesRegex(TypeError, 'non-empty exact bytes'):
                    check(0x1000, bad_want, 'entry')
        for bad_va in (True, '0x1000', 4096.0, None):
            with self.subTest(va=bad_va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    check(bad_va, b'\xf3', 'entry')
        with self.assertRaisesRegex(TypeError, 'exact str label'):
            check(0x1000, b'\xf3\x0f\x1e\xfa', 123)
        self.assertEqual(fails, [])
        check(0x1000, b'\xf3\x0f\x1e\xfa', 'entry')
        with self.assertRaises(SystemExit):
            check(0x1000, b'\x00', 'mismatch')
        self.assertEqual(fails, ['mismatch at 0x1000: f3 != 00'])


if __name__ == '__main__':
    unittest.main()
