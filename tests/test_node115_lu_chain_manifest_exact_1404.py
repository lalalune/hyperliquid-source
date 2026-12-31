"""Regression: test_node115_lu_chain must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_chain.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_chain.py', '../../../tests/test_node115_lu_chain_identity.py', '../../../tools/node115_lu_chain.py', 'EVIDENCE.md', 'README.md', 'ch_exit.hex', 'ch_exit.objdump.txt', 'ch_head.hex', 'ch_head.objdump.txt', 'ch_join.hex', 'ch_join.objdump.txt', 'ch_mid.hex', 'ch_mid.objdump.txt', 'ch_next.hex', 'ch_next.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
