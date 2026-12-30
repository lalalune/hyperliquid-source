"""Regression: research/work-items/RE-001-stats-write-side-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-stats-write-side-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'boundary_gen.txt', 'callers.tsv', 'census.py', 'cpu_shard_pick.txt', 'delegate_getter.txt', 'dispatch.tsv', 'export_excerpts.py', 'frames.txt', 'get_reset_ticker.txt', 'hist_bucket_index.txt', 'hist_id_check.txt', 'hist_locked_init.txt', 'hist_record.txt', 'hist_shared_init.txt', 'lcg_seed.txt', 'mutex_lock.txt', 'mutex_unlock.txt', 'record_hist.txt', 'record_hist_devirt.txt', 'record_tick.txt', 'records.json', 'relocations.txt', 'reset_cleanup.txt', 'reset_cleanup2.txt', 'reset_stats.txt', 'set_cleanup.txt', 'set_core.txt', 'set_ticker.txt', 'stats_ctor.txt', 'stats_dtor.txt', 'stats_name.txt', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
