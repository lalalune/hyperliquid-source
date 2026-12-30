"""Regression: research/work-items/RE-001-stats-version-fetch-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-stats-version-fetch-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'bound_getter.txt', 'callers.tsv', 'census.py', 'chain_dtor.txt', 'chain_init.txt', 'cleanup.txt', 'default_produce.txt', 'export_excerpts.py', 'forward_produce.txt', 'frames.txt', 'initializer.txt', 'main.txt', 'parse_u64.txt', 'records.json', 'relocations.txt', 'site-5e61b9e.txt', 'site-5e61bc6.txt', 'state_init.txt', 'status_builder.txt', 'string_ctor.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
