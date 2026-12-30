"""Regression: test_node115_lu_release must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_release.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_release.py', '../../../tests/test_node115_lu_release_identity.py', '../../../tools/node115_lu_release.py', 'EVIDENCE.md', 'README.md', 'records.json', 'rel_flag.hex', 'rel_flag.objdump.txt', 'rel_head.hex', 'rel_head.objdump.txt', 'rel_retry.hex', 'rel_retry.objdump.txt', 'rel_tail.hex', 'rel_tail.objdump.txt', 'rel_vcall.hex', 'rel_vcall.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
