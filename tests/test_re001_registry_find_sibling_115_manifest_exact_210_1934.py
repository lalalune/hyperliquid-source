"""Regression: research/work-items/RE-001-registry-find-sibling-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-registry-find-sibling-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'excerpts/delegate_impl.txt', 'excerpts/element_scan.txt', 'excerpts/ends_with.txt', 'excerpts/entry.txt', 'excerpts/fallback_delegate.txt', 'excerpts/find_e70.txt', 'excerpts/find_norm.txt', 'excerpts/hash_name_find.txt', 'excerpts/kind_dispatch.txt', 'excerpts/map_clear.txt', 'excerpts/move_assign.txt', 'excerpts/name_lookup.txt', 'excerpts/no_equals.txt', 'excerpts/parser.txt', 'excerpts/resolve_no_equals.txt', 'excerpts/shared_release.txt', 'excerpts/status_builder.txt', 'excerpts/str_compare.txt', 'excerpts/zero_stub.txt', 'export_excerpts.py', 'frames.txt', 'records.json', 'relocations.txt', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
