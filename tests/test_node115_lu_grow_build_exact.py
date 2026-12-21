"""Exact-shape controls for tools/node115_lu_grow_build.py.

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


class TxtDrExactTests(unittest.TestCase):
    def test_txt_dr_exact_int_va_n(self):
        txt, dr = load_funcs('node115_lu_grow_build', ['txt', 'dr'])
        data = bytes(range(256)) * 40
        # txt(True, 4) previously read tail bytes; txt(va, True) read 1 byte.
        for fn, base in [(txt, 0x1000), (dr, 0x2000)]:
            for bad in [(True, 4), (base, True), (float(base), 4), (base, '4'), (base, None)]:
                with self.subTest(fn=fn.__name__, bad=bad):
                    with self.assertRaisesRegex(TypeError, 'exact int'):
                        fn(bad[0], bad[1], data)
            for bad in [(0, 4), (base - 1, 4), (base, -1)]:
                with self.subTest(fn=fn.__name__, bad=bad):
                    with self.assertRaisesRegex(ValueError, 'va >='):
                        fn(bad[0], bad[1], data)
            self.assertEqual(fn(base, 4, data), data[:4])


if __name__ == '__main__':
    unittest.main()
