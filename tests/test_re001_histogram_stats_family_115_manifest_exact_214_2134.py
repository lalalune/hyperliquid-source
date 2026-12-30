"""Regression: research/work-items/RE-001-histogram-stats-family-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-histogram-stats-family-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'average.txt', 'average_thunk.txt', 'boundaries.tsv', 'boundaries_dtor.txt', 'boundaries_init.txt', 'boundaries_static_init.txt', 'bucket_count_init.txt', 'bucket_index.txt', 'callers.tsv', 'census.py', 'empty_check.txt', 'empty_thunk.txt', 'export_excerpts.py', 'frames.txt', 'locked_init.txt', 'max_accessor.txt', 'median.txt', 'median_thunk.txt', 'merge_entry.txt', 'merge_inner.txt', 'merge_wrapper.txt', 'min_accessor.txt', 'name_accessor.txt', 'percentile.txt', 'percentile_struct.txt', 'percentile_struct_thunk.txt', 'percentile_thunk.txt', 'record.txt', 'record_thunk.txt', 'records.json', 'relocations.txt', 'renderer.txt', 'renderer_cleanup.txt', 'shared_init.txt', 'stddev.txt', 'stddev_thunk.txt', 'tostring_entry.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
