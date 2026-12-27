"""Regression: test_node115_lu_merge_callers must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_merge_callers.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_merge_callers.py', '../../../tests/test_node115_lu_merge_callers_identity.py', '../../../tools/node115_lu_merge_callers.py', 'EVIDENCE.md', 'README.md', 'mc_callA.hex', 'mc_callA.objdump.txt', 'mc_entryB.hex', 'mc_entryB.objdump.txt', 'mc_exitB.hex', 'mc_exitB.objdump.txt', 'mc_lockB.hex', 'mc_lockB.objdump.txt', 'mc_mergeB.hex', 'mc_mergeB.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
