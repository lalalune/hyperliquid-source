"""Regression: research/work-items/RE-001-stats-produce-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-stats-produce-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'acquire.txt', 'callers.tsv', 'census.py', 'export_excerpts.py', 'frames.txt', 'histogram_builder.txt', 'histogram_delete.txt', 'histogram_init_a.txt', 'histogram_init_b.txt', 'histogram_merge.txt', 'histogram_percentiles.txt', 'histogram_thunk.txt', 'log_dispatch.txt', 'main.txt', 'mutex_lock.txt', 'mutex_unlock.txt', 'rebuild_caller.txt', 'records.json', 'relocations.txt', 'shared_ptr_copy.txt', 'stats_copy_site.txt', 'stats_emit.txt', 'ticker_getter.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
