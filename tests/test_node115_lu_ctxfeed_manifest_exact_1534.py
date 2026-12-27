"""Regression: test_node115_lu_ctxfeed must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_ctxfeed.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_ctxfeed.py', '../../../tests/test_node115_lu_ctxfeed_identity.py', '../../../tools/node115_lu_ctxfeed.py', 'EVIDENCE.md', 'README.md', 'ctx_entry.hex', 'ctx_entry.objdump.txt', 'ctx_gate.hex', 'ctx_gate.objdump.txt', 'ctx_gen.hex', 'ctx_gen.objdump.txt', 'ctx_site1.hex', 'ctx_site1.objdump.txt', 'ctx_site3.hex', 'ctx_site3.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
