"""Regression test (RE-001-field-accessors-115)."""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-field-accessors-115/verify.py').read_text()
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
    def test_all_columns_bound(self):
        good = "\n".join(['site\tleaf\tcaller_function\targument', '0x5f6eb88\t0x5d8d0c0\t0x5f6eb50..0x5f6eb96 (record-fill routine, open PR #2378)\trdi = qword at [rdi+0x40] of the record-fill source (its +0x40 subobject); result stored as a dword at dst+0x60, with 1 stored at dst+0x7d', '0x5f96156\t0x5d8d0c0\t0x5f95b80..0x5f98c8d\trdi = qword at [rbx+0x40]; result tested: nonzero jumps to 0x5f9782c, zero falls through to load [rdi+0x110]', '0x5f97841\t0x5d8d0c0\t0x5f95b80..0x5f98c8d\trdi = qword at [rbx+0x40] (carried from the 0x5f96156 post path); dst r14 = qword at (qword at (qword at [rbp-0x690] + 0x268) + 0x48); result stored as a dword at dst+0x60, with 1 stored at dst+0x7d; then jumps to 0x5f96167', '0x5f9ab06\t0x5d8d0c0\t0x5f9a580..0x5f9aca9\trdi = qword at [rbx+0x40]; result moved to edi and pushed as a stack argument of the following call', "0x5f9dfa1\t0x5d8d0d0\t0x5f9daf0..0x5f9eccd\trdi = qword at [[rbp+0x60]+0x40], esi = dword at [rbp+0x170]; first of a four-leaf raise sequence (then open PR #2374's max and advance leaves on [rbp+0x60])", '0x5d95e21\t0x5d8d0e0\t0x5d954b0..0x5d96890\trdi = qword at [rbx+0x958]; result compared against 9 unsigned, above jumps to 0x5d962d0', '0x5de3c20\t0x5d8d0e0\t0x5de3340..0x5de404e\trdi = qword at [[rbx+0x68]+0x40]; result compared against 1 unsigned, at-or-below jumps to 0x5de33ce', '0x5e8ecdd\t0x5d8d0e0\t0x5e8e4a0..0x5e8ee70\trdi = qword at [[rbx+0x68]+0x40]; result compared against 1 unsigned, at-or-below jumps to 0x5e8ed23']) + "\n"
        self.assertIsNone(callers_mismatch(good))
        bad = good.replace("0x5f95b80..0x5f98c8d", "0x5f95000..0x5f98c8d", 1)
        self.assertEqual(callers_mismatch(bad), "callers.tsv")

if __name__ == '__main__':
    unittest.main()
