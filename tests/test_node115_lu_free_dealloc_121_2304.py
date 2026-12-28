"""Regression: test_node115_lu_free_dealloc must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_free_dealloc.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_free_dealloc.py', '../../../tests/test_node115_lu_free_dealloc_identity.py', '../../../tools/node115_lu_free_dealloc.py', 'EVIDENCE.md', 'README.md', 'dealloc.hex', 'dealloc.objdump.txt', 'drop110.hex', 'drop110.objdump.txt', 'drop9f0.hex', 'drop9f0.objdump.txt', 'free.hex', 'free.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
