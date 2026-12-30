"""Regression: research/work-items/RE-001-skiplist-holder-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-skiplist-holder-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'accessor_hash.txt', 'accessor_skip.txt', 'base_init.txt', 'callers.tsv', 'census.py', 'dispatcher.txt', 'export_excerpts.py', 'frames.txt', 'hash_factory_ctor.txt', 'holder_ctor.txt', 'parse_stub.txt', 'pushback.txt', 'records.json', 'release.txt', 'relocations.txt', 'replace.txt', 'setter_hash.txt', 'setter_skip.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
