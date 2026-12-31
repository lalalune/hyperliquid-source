"""vault-split-body115-tsv-duplicate-header: duplicate TSV header / tab-newline cell / width mismatch must be rejected."""
import ast
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/vault_split_body115.py'
def _extract():
    src = TARGET.read_text(encoding='utf-8')
    tree = ast.parse(src)
    fns = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in ('tsv', '_exact_cell')]
    ns = {}
    exec(compile(ast.Module(body=fns, type_ignores=[]), '<fn>', 'exec'), ns)
    return ns['tsv']
class TsvDuplicateHeaderTests(unittest.TestCase):
    def test_well_formed_ok(self):
        fn = _extract()
        self.assertEqual(fn('x.tsv', ('a', 'b'), [(1, 'x')]), ('x.tsv', 'a\tb\n1\tx\n'))
    def test_bad_0(self):
        fn = _extract()
        with self.assertRaises(ValueError):
            fn('x.tsv', ('a', 'a'), [(1, 2)])
    def test_bad_1(self):
        fn = _extract()
        with self.assertRaises(ValueError):
            fn('x.tsv', ('a', 'b'), [(1, 'x\ty')])
    def test_bad_2(self):
        fn = _extract()
        with self.assertRaises(ValueError):
            fn('x.tsv', ('a', 'b'), [(1, 'x\ny')])
    def test_bad_3(self):
        fn = _extract()
        with self.assertRaises(ValueError):
            fn('x.tsv', ('a', 'b'), [(1,)])
if __name__ == '__main__':
    unittest.main()
