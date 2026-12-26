"""Regression test (RE-001-tree-find-5d4ec40-115)."""
import ast
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-tree-find-5d4ec40-115/verify.py').read_text()
tree = ast.parse(SOURCE)
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) == 'callers_tsv_mismatch'
              or any(getattr(t, 'id', '') in ('PIN_KEYS', 'CALL_KEYS')
                     for t in getattr(n, 'targets', [])))]
ns = {'re': re}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
callers_tsv_mismatch = ns['callers_tsv_mismatch']

class Exactness(unittest.TestCase):
    def test_unknown_target_row_now_rejected(self):
        good = ["0x5d88c34\t0x5d4ec40\t0x5d88840..0x5d89173\tcall",
                "0x5d88d3c\t0x5d4ec40\t0x5d88840..0x5d89173\tcall"]
        self.assertIsNone(callers_tsv_mismatch(good, {"0x5d4ec40"}))
        # An extra row for a bogus target used to be grouped and ignored.
        bad = good + ["0x5d88c34\t0xdead\t0x5d88840..0x5d89173\tcall"]
        self.assertIsNotNone(callers_tsv_mismatch(bad, {"0x5d4ec40"}))
        self.assertIsNotNone(callers_tsv_mismatch(
            good + [good[0] + "\textra"], {"0x5d4ec40"}))


if __name__ == '__main__':
    unittest.main()
