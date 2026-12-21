"""Exact-shape controls for tools/node115_lu_flag_completion.py.

Importing the verifier is avoided: helpers are extracted via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_funcs(stem, names):
    source = (ROOT / 'tools' / f'{stem}.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [n for n in tree.body
            if (isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', '') in ('TEXT_VA', 'TEXT_OFF'))
            or (isinstance(n, ast.FunctionDef) and n.name in names)]
    namespace = {}
    exec(compile(ast.Module(body=body, type_ignores=[]), f'{stem}.py', 'exec'), namespace)
    return [namespace[name] for name in names]


class TextBytesExactTests(unittest.TestCase):
    def test_text_bytes_exact_int_range(self):
        (text_bytes,) = load_funcs('node115_lu_flag_completion', ['text_bytes'])
        data = bytes(range(256)) * 40
        # True start previously sliced tail bytes; reversed gave empty.
        for bad in [(True, 0x1419304), (0x1419300, float(0x1419304)), ('0x1419300', 0x1419304), (0x1419300, None)]:
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(TypeError, 'exact int'):
                    text_bytes(data, *bad)
        for bad in [(0, 0x1419304), (0x14192FF, 0x1419304), (0x1419304, 0x1419300)]:
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, 'TEXT_VA <= va_start <= va_end'):
                    text_bytes(data, *bad)
        self.assertEqual(text_bytes(data, 0x1419300, 0x1419304), data[0x1418300:0x1418304])


if __name__ == '__main__':
    unittest.main()
