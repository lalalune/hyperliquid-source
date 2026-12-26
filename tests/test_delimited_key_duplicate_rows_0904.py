"""Regression test (RE-001-delimited-key-parse-eb60-115)."""
import ast
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-delimited-key-parse-eb60-115/verify.py').read_text()
tree = ast.parse(SOURCE)
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) == 'exact_rows_mismatch'
              or any(getattr(t, 'id', '') in ('PIN_KEYS', 'CALL_KEYS')
                     for t in getattr(n, 'targets', [])))]
ns = {'re': re}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
exact_rows_mismatch = ns['exact_rows_mismatch']

class Exactness(unittest.TestCase):
    def test_duplicate_row_no_longer_replaces_missing_one(self):
        expected = [("0x606f07c", "0x606ef50..0x606f91f", "direct call"),
                    ("0x606f1bd", "0x606ef50..0x606f91f", "direct call")]
        self.assertIsNone(exact_rows_mismatch(expected, expected))
        # Count + membership used to accept this duplicated first row.
        self.assertIsNotNone(
            exact_rows_mismatch([expected[0], expected[0]], expected))


if __name__ == '__main__':
    unittest.main()
