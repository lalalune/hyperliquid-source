"""Regression: research/work-items/RE-001-registry-create-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-registry-create-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'excerpts/creator.txt', 'excerpts/factory_matches.txt', 'excerpts/factory_name.txt', 'excerpts/find_wrapper.txt', 'excerpts/host.txt', 'excerpts/manager.txt', 'excerpts/match_helper.txt', 'excerpts/pattern_matches.txt', 'excerpts/pattern_name.txt', 'excerpts/stats_ctor.txt', 'excerpts/stats_dtor.txt', 'excerpts/stats_dtor_delete.txt', 'excerpts/status_builder.txt', 'excerpts/submatch.txt', 'excerpts/translator.txt', 'export_excerpts.py', 'frames.txt', 'records.json', 'relocations.txt', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
