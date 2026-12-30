"""Regression: research/work-items/RE-001-skiplist-rep-factory-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-skiplist-rep-factory-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'arena_init.txt', 'arena_stat.txt', 'arena_subinit.txt', 'callers.tsv', 'census.py', 'export_excerpts.py', 'factory.txt', 'frames.txt', 'fwd_rep_slot19.txt', 'fwd_slot20.txt', 'holder_ctor.txt', 'huge_align.txt', 'noop_rep_slot10.txt', 'noop_rep_slot11.txt', 'owner_noncanon.txt', 'owner_window.txt', 'records.json', 'relocations.txt', 'small_init.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
