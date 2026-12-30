"""Regression: research/work-items/RE-001-basic-stats-factory-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-basic-stats-factory-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'excerpts/counted_impl_destroy.txt', 'excerpts/counted_impl_dispose.txt', 'excerpts/counted_impl_dtor.txt', 'excerpts/counted_impl_dtor_delete.txt', 'excerpts/counted_impl_get_deleter.txt', 'excerpts/counted_stats_destroy.txt', 'excerpts/counted_stats_dispose.txt', 'excerpts/counted_stats_dtor.txt', 'excerpts/counted_stats_dtor_delete.txt', 'excerpts/counted_stats_get_deleter.txt', 'excerpts/creator.txt', 'excerpts/factory_dtor.txt', 'excerpts/factory_dtor_delete.txt', 'excerpts/factory_matches.txt', 'excerpts/factory_name.txt', 'excerpts/host.txt', 'excerpts/inplace_library_destroy.txt', 'excerpts/inplace_library_dispose.txt', 'excerpts/inplace_library_dtor.txt', 'excerpts/inplace_library_dtor_delete.txt', 'excerpts/inplace_library_get_deleter.txt', 'excerpts/inplace_registry_destroy.txt', 'excerpts/inplace_registry_dispose.txt', 'excerpts/inplace_registry_dtor.txt', 'excerpts/inplace_registry_dtor_delete.txt', 'excerpts/inplace_registry_get_deleter.txt', 'excerpts/manager.txt', 'excerpts/map_op.txt', 'excerpts/match_helper.txt', 'excerpts/mutex_init.txt', 'excerpts/options_record.txt', 'excerpts/pattern_dtor.txt', 'excerpts/pattern_dtor_delete.txt', 'excerpts/pattern_matches.txt', 'excerpts/pattern_name.txt', 'excerpts/register.txt', 'excerpts/registry_default.txt', 'excerpts/shard_store.txt', 'excerpts/stats_ctor.txt', 'excerpts/stats_dtor.txt', 'excerpts/stats_dtor_delete.txt', 'excerpts/submatch.txt', 'excerpts/vector_grow.txt', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'records.json', 'relocations.txt', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
