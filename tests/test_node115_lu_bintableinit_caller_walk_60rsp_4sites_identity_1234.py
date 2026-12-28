"""Regression: test_node115_lu_bintableinit_caller_walk_60rsp_4sites_identity must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_lu_bintableinit_caller_walk_60rsp_4sites_identity.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node115_lu_bintableinit_caller_walk_60rsp_4sites.py', '../../../tests/test_node115_lu_bintableinit_caller_walk_60rsp_4sites_identity.py', '../../../tools/node115_lu_bintableinit_caller_walk_60rsp_4sites.py', 'EVIDENCE.md', 'README.md', 'bintableinit_caller_walk_60rsp_4sites.hex', 'bintableinit_caller_walk_60rsp_4sites.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
