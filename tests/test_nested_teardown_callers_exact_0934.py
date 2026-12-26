"""Regression test (RE-001-nested-array-teardown-58f10-115)."""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-nested-array-teardown-58f10-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_CALLER_ROWS', 'callers_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want
                     for t in getattr(n, 'targets', [])))]
ns = {}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
EXPECTED_CALLER_ROWS = ns['EXPECTED_CALLER_ROWS']
callers_mismatch = ns['callers_mismatch']

class Exactness(unittest.TestCase):
    def test_callers_read(self):
        good = "\n".join(['site\tkind\tcaller_fde\trdi_source', '0x5d60e40\tcall\t0x5d60df2..0x5d60f99\tlea -0x248(%rbp),%rdi', '0x5d60f28\tcall\t0x5d60df2..0x5d60f99\tlea 0x8(%rbx),%rdi', '0x5d616f9\tcall\t0x5d60fa0..0x5d623e0\tlea -0x248(%rbp),%rdi', '0x5d78a28\tcall\t0x5d789ce..0x5d78b40\tlea -0x328(%rbp),%rdi', '0x5d79991\tcall\t0x5d78b40..0x5d7a806\tlea -0x328(%rbp),%rdi', '0x5e7039a\tcall\t0x5e702fc..0x5e704b9\tlea -0x288(%rbp),%rdi', '0x5e7c9b7\tcall\t0x5e7c960..0x5e7ca7e\tlea -0x248(%rbp),%rdi', '0x5e9dd5f\tcall\t0x5e9dd44..0x5e9de2b\tlea 0x260(%rbx),%rdi', '0x5ecc4e8\tcall\t0x5ecc45e..0x5ecc625\tlea -0x2d8(%rbp),%rdi', '0x5f1969f\tcall\t0x5f19680..0x5f19739\tlea 0xb0(%rbx),%rdi']) + "\n"
        self.assertIsNone(callers_mismatch(good))
        bad = good.replace("0x5d60df2..0x5d60f99", "0x5d60000..0x5d60f99", 1)
        self.assertEqual(callers_mismatch(bad), "callers.tsv")
        self.assertEqual(callers_mismatch(good + good.splitlines()[1] + "\n"),
                         "callers.tsv")

if __name__ == '__main__':
    unittest.main()
