"""Regression test (RE-001-range-tombstone-cache-115)."""
import ast
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-range-tombstone-cache-115/verify.py').read_text()
tree = ast.parse(SOURCE)
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) == 'frames_mismatch'
              or any(getattr(t, 'id', '') in ('PIN_KEYS', 'CALL_KEYS')
                     for t in getattr(n, 'targets', [])))]
ns = {'re': re}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
frames_mismatch = ns['frames_mismatch']

class Exactness(unittest.TestCase):
    def test_dw_cfa_rows_now_checked(self):
        fresh = "00745774 000000000000004c 00015548 FDE cie=00730230 pc=0000000005f0a9c0..0000000005f0b04c\n  DW_CFA_offset: r15 (r15) at cfa-16\n"
        good = fresh.splitlines()
        self.assertIsNone(frames_mismatch(good, fresh, expected=2))
        # A corrupted DW_CFA row used to pass: only FDE headers were read.
        bad = [good[0], "  DW_CFA_offset: r15 (r15) at cfa-99"]
        self.assertIsNotNone(frames_mismatch(bad, fresh, expected=2))
        self.assertIsNotNone(frames_mismatch(good[:1], fresh, expected=2))


if __name__ == '__main__':
    unittest.main()
