"""Regression test (RE-001-footer-magic-115)."""
import ast
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-footer-magic-115/verify.py').read_text()
tree = ast.parse(SOURCE)
node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'caller_fde_mismatch')
ns = {'re': re}
exec(compile(ast.Module(body=[node], type_ignores=[]), 'verify.py', 'exec'), ns)
caller_fde_mismatch = ns['caller_fde_mismatch']

class CallerFdeColumns(unittest.TestCase):
    def test_ignored_columns_now_checked(self):
        ranges = {(0x1000, 0x2000)}
        good = [('0x1100', 'call', '0x1000', '0x2000')]
        self.assertIsNone(caller_fde_mismatch(good, ranges))
        # Tampering caller_fde_end used to pass: only site/kind were compared.
        bad = [('0x1100', 'call', '0x1000', '0x9999')]
        self.assertIsNotNone(caller_fde_mismatch(bad, ranges))
        # A site outside its claimed caller FDE is also rejected.
        outside = [('0x2100', 'call', '0x1000', '0x2000')]
        self.assertIsNotNone(caller_fde_mismatch(outside, ranges))


if __name__ == '__main__':
    unittest.main()
