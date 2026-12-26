"""Regression test (RE-009-node115-quantity-sort-budget-fallback)."""
import ast
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-009-node115-quantity-sort-budget-fallback/verify.py').read_text()
tree = ast.parse(SOURCE)
node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'parse_windows')
ns = {'re': re}
exec(compile(ast.Module(body=[node], type_ignores=[]), 'verify.py', 'exec'), ns)
parse_windows = ns['parse_windows']

class WindowsExact(unittest.TestCase):
    TEXT = " 4290aaf:\t48 83 fe 21 \tcmp\n 4290ab3:\t73 1e \tjae\n"

    def test_duplicate_row_rejected(self):
        self.assertEqual(len(parse_windows(self.TEXT)), 2)
        # A second row for the same address used to silently overwrite
        # the first, so a wrong-bytes row could be hidden by a later one.
        with self.assertRaises(AssertionError):
            parse_windows(self.TEXT + " 4290aaf:\t90 90 90 90 \tnop\n")


if __name__ == '__main__':
    unittest.main()
