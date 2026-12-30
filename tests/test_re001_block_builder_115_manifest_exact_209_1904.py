"""Regression: research/work-items/RE-001-block-builder-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-block-builder-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'add.txt', 'callers.tsv', 'census.py', 'ctor.txt', 'estimate.txt', 'export_excerpts.py', 'finish.txt', 'frames.txt', 'hash.txt', 'hash_add.txt', 'hash_finish.txt', 'hash_reset.txt', 'records.json', 'relocations.txt', 'reset.txt', 'trailer.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
