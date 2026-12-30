"""Regression: tools/node115_lu_opt_groups21_25_leaves.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/node115_lu_opt_groups21_25_leaves.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['../../../tests/test_node115_lu_opt_groups21_25_leaves.py', '../../../tools/node115_lu_opt_groups21_25_leaves.py', 'EVIDENCE.md', 'README.md', 'background_thread.hex', 'background_thread.objdump.txt', 'dirty_decay_ms.hex', 'dirty_decay_ms.objdump.txt', 'max_background_threads.hex', 'max_background_threads.objdump.txt', 'mutex_max_spin.hex', 'mutex_max_spin.objdump.txt', 'oversize_threshold.hex', 'oversize_threshold.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
