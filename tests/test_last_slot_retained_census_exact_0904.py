"""Regression test (RE-001-last-slot-scan-52bb0-115)."""
import ast
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-last-slot-scan-52bb0-115/verify.py').read_text()
tree = ast.parse(SOURCE)
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) == 'retained_mismatch'
              or any(getattr(t, 'id', '') in ('PIN_KEYS', 'CALL_KEYS')
                     for t in getattr(n, 'targets', [])))]
ns = {'re': re}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
retained_mismatch = ns['retained_mismatch']

class Exactness(unittest.TestCase):
    def test_retained_files_now_read(self):
        good_c = "site\tkind\tcaller_fde\n0x5ded3c7\tcall\t0x5decc70..0x5dedffa\n"
        self.assertIsNone(retained_mismatch(good_c, "none\n"))
        # A different caller FDE used to pass: the file was never opened.
        bad_c = good_c.replace("0x5decc70", "0x5de0000")
        self.assertEqual(retained_mismatch(bad_c, "none\n"), "callers.tsv")
        self.assertEqual(retained_mismatch(good_c, "0x5d52bb0\n"),
                         "relocations.txt")


if __name__ == '__main__':
    unittest.main()
