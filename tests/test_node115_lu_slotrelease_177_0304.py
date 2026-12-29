"""Regression: test_node115_lu_slotrelease must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_slotrelease.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_slotrelease.py', '../../../tests/test_node115_lu_slotrelease_identity.py', '../../../tools/node115_lu_slotrelease.py', 'EVIDENCE.md', 'README.md', 'records.json', 'sr_acct.hex', 'sr_acct.objdump.txt', 'sr_cache.hex', 'sr_cache.objdump.txt', 'sr_clear.hex', 'sr_clear.objdump.txt', 'sr_entry.hex', 'sr_entry.objdump.txt', 'sr_index.hex', 'sr_index.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
