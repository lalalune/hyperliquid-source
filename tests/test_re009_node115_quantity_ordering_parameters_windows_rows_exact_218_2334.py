"""fix(re009-node115-quantity-ordering-parameters-windows-rows-exact): windows row check passes with duplicated or dropped rows."""
import ast
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-quantity-ordering-parameters/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert row_lines_218_2334 == len(rows) == 57', src)
        self.assertIn('row_lines_218_2334 += 1', src)
        self.assertNotIn('assert len(rows) >= 46', src)
if __name__ == "__main__":
    unittest.main()
