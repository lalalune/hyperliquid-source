"""Regression test (RE-001-introsort-loop-4a3f0-115)."""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-introsort-loop-4a3f0-115/verify.py').read_text()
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
    def test_fde_columns_bound(self):
        good = "\n".join(['site\tkind\tcaller_fde_start\tcaller_fde_end', '0x5d4a5d9\tcall\t0x5d4a3f0\t0x5d4a698', '0x5d504ef\tcall\t0x5d50470\t0x5d506a8', '0x5d601cf\tcall\t0x5d60090\t0x5d60388', '0x5d7a128\tcall\t0x5d78b40\t0x5d7a806']) + "\n"
        self.assertIsNone(callers_mismatch("callers.tsv", good))
        bad = good.replace("0x5d50470", "0x5d50000")
        self.assertEqual(callers_mismatch("callers.tsv", bad), "callers.tsv")
        good2 = "\n".join(['site\tkind\tcaller_fde_start\tcaller_fde_end', '0x5d4a62d\tcall\t0x5d4a3f0\t0x5d4a698', '0x5d4a66f\tcall\t0x5d4a3f0\t0x5d4a698']) + "\n"
        self.assertIsNone(callers_mismatch("helper_callers.tsv", good2))

if __name__ == '__main__':
    unittest.main()
