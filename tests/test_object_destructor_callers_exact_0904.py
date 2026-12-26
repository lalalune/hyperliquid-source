"""Regression test (RE-001-object-destructor-5b3a0-115)."""
import ast
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-object-destructor-5b3a0-115/verify.py').read_text()
tree = ast.parse(SOURCE)
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) == 'callers_mismatch'
              or any(getattr(t, 'id', '') in ('PIN_KEYS', 'CALL_KEYS')
                     for t in getattr(n, 'targets', [])))]
ns = {'re': re}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
callers_mismatch = ns['callers_mismatch']

class Exactness(unittest.TestCase):
    def test_tsv_columns_and_extra_rows_now_checked(self):
        good = ["site\tkind\tcaller_fde",
                "0x5d8489f\tcall\t0x5d8479c..0x5d85475"]
        self.assertIsNone(callers_mismatch("\n".join(good) + "\n", good))
        # Wrong kind/caller FDE used to pass: only "0x5d8489f" was searched.
        bad = "\n".join([good[0],
                         "0x5d8489f\ttail jump\t0x1..0x2"]) + "\n"
        self.assertIsNotNone(callers_mismatch(bad, good))
        extra = "\n".join(good + [good[1]]) + "\n"
        self.assertIsNotNone(callers_mismatch(extra, good))


if __name__ == '__main__':
    unittest.main()
