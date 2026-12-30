"""Regression: research/work-items/RE-001-writebatch-ops-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-writebatch-ops-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'batch_ctor.txt', 'batch_dtor.txt', 'callers.tsv', 'census.py', 'cf_resolve.txt', 'export_excerpts.py', 'frames.txt', 'guard_main.txt', 'impl_delete.txt', 'impl_deleterange.txt', 'impl_merge.txt', 'impl_put.txt', 'impl_putentity.txt', 'impl_singledelete.txt', 'inner_delete.txt', 'inner_deleterange.txt', 'inner_merge.txt', 'inner_put.txt', 'inner_putentity.txt', 'inner_singledelete.txt', 'mid_delete.txt', 'mid_deleterange.txt', 'mid_merge.txt', 'mid_put.txt', 'mid_putentity.txt', 'mid_singledelete.txt', 'records.json', 'relocations.txt', 'strdup.txt', 'tail_delete.txt', 'tail_deleterange.txt', 'tail_merge.txt', 'tail_put.txt', 'tail_singledelete.txt', 'verify.py', 'wrap_delete.txt', 'wrap_deleterange.txt', 'wrap_merge.txt', 'wrap_put.txt', 'wrap_putentity.txt', 'wrap_singledelete.txt']", src)
if __name__ == "__main__":
    unittest.main()
