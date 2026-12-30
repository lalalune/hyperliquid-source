"""Regression: research/work-items/RE-001-find-family-hosts-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-find-family-hosts-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'excerpts/block_creator.txt', 'excerpts/block_ctor.txt', 'excerpts/block_table.txt', 'excerpts/block_table_cleanup.txt', 'excerpts/clear_string.txt', 'excerpts/counted_release.txt', 'excerpts/cstr_ctor_607d9f0.txt', 'excerpts/cstr_ctor_60b7d80.txt', 'excerpts/cstr_dup.txt', 'excerpts/delegate_impl.txt', 'excerpts/element_scan.txt', 'excerpts/element_scan_host.txt', 'excerpts/element_scan_host_cleanup.txt', 'excerpts/ends_with.txt', 'excerpts/entry.txt', 'excerpts/fallback_delegate.txt', 'excerpts/find_e70.txt', 'excerpts/find_norm.txt', 'excerpts/hash_name_find.txt', 'excerpts/kind_dispatch.txt', 'excerpts/map_clear.txt', 'excerpts/map_erase_next.txt', 'excerpts/map_find_name.txt', 'excerpts/map_insert.txt', 'excerpts/matcher.txt', 'excerpts/move_assign.txt', 'excerpts/name_lookup.txt', 'excerpts/no_equals.txt', 'excerpts/options_list_destroy.txt', 'excerpts/options_record_append.txt', 'excerpts/parser.txt', 'excerpts/plain_creator.txt', 'excerpts/plain_ctor.txt', 'excerpts/plain_table.txt', 'excerpts/plain_table_cleanup.txt', 'excerpts/resolve_no_equals.txt', 'excerpts/resolver.txt', 'excerpts/shared_release.txt', 'excerpts/status_builder.txt', 'excerpts/str_compare.txt', 'excerpts/value_copy.txt', 'excerpts/value_dtor.txt', 'excerpts/walker.txt', 'excerpts/zero_stub.txt', 'export_excerpts.py', 'frames.txt', 'records.json', 'relocations.txt', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
