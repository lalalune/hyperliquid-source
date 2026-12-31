"""Regression: test_node115_lu_descbuild must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_descbuild.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_descbuild.py', '../../../tests/test_node115_lu_descbuild_identity.py', '../../../tools/node115_lu_descbuild.py', 'EVIDENCE.md', 'README.md', 'db_entry.hex', 'db_entry.objdump.txt', 'db_final.hex', 'db_final.objdump.txt', 'db_first.hex', 'db_first.objdump.txt', 'db_main.hex', 'db_main.objdump.txt', 'db_thunk.hex', 'db_thunk.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
