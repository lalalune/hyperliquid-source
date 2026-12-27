"""Regression: test_node115_lu_bintableinit_caller_2walk_constwrite_1site_identity must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_bintableinit_caller_2walk_constwrite_1site_identity.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['EVIDENCE.md', 'README.md', 'bintableinit_caller_2walk_constwrite_1site.hex', 'bintableinit_caller_2walk_constwrite_1site.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
