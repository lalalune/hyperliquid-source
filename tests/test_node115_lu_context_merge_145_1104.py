"""Regression: test_node115_lu_context_merge must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_context_merge.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_context_merge.py', '../../../tests/test_node115_lu_context_merge_identity.py', '../../../tools/node115_lu_context_merge.py', 'EVIDENCE.md', 'README.md', 'mg_entry.hex', 'mg_entry.objdump.txt', 'mg_exit.hex', 'mg_exit.objdump.txt', 'mg_loop.hex', 'mg_loop.objdump.txt', 'mg_scalar.hex', 'mg_scalar.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
