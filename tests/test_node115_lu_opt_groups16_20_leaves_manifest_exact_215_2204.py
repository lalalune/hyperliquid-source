"""Regression: tools/node115_lu_opt_groups16_20_leaves.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/node115_lu_opt_groups16_20_leaves.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['../../../tests/test_node115_lu_opt_groups16_20_leaves.py', '../../../tools/node115_lu_opt_groups16_20_leaves.py', 'EVIDENCE.md', 'README.md', 'dss.hex', 'dss.objdump.txt', 'metadata_thp.hex', 'metadata_thp.objdump.txt', 'narenas.hex', 'narenas.objdump.txt', 'percpu_arena.hex', 'percpu_arena.objdump.txt', 'records.json', 'retain.hex', 'retain.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
