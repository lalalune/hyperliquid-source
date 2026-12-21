"""Exact-shape controls for tools/node115_lu_acquire_release_callers.py.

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
    def test_text_bytes_exact_int_va_n(self):
        (text_bytes,) = load_funcs('node115_lu_acquire_release_callers', ['text_bytes'])
        data = bytes(range(256)) * 40
        # text_bytes(data, True, 4) previously read tail bytes; n=True read 1.
        for bad in [(True, 4), (0x1000, True), (4096.0, 4), (0x1000, '4'), (0x1000, None)]:
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(TypeError, 'exact int'):
                    text_bytes(data, *bad)
        for bad in [(0, 4), (0xFFF, 4), (0x1000, -1)]:
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, 'va >= 0x1000 and n >= 0'):
                    text_bytes(data, *bad)
        self.assertEqual(text_bytes(data, 0x1000, 4), data[:4])
        self.assertEqual(text_bytes(data, 0x2AC0F8F, 1), data[0x2AC0F8F - 0x1000:0x2AC0F8F - 0x1000 + 1])


if __name__ == '__main__':
    unittest.main()
