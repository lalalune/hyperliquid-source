"""Regression: research/work-items/RE-001-default-name-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-default-name-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'excerpts/canonical_name.txt', 'excerpts/create_host.txt', 'excerpts/find_entry.txt', 'excerpts/find_norm.txt', 'excerpts/initializer.txt', 'excerpts/kind_validator.txt', 'excerpts/map_find_name.txt', 'excerpts/matcher.txt', 'excerpts/matcher_wrapper.txt', 'excerpts/once_init_create.txt', 'excerpts/once_init_release.txt', 'excerpts/release_host.txt', 'excerpts/resolver_host.txt', 'excerpts/status_builder.txt', 'excerpts/string_equal.txt', 'excerpts/twin_a.txt', 'excerpts/twin_b.txt', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'records.json', 'relocations.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
