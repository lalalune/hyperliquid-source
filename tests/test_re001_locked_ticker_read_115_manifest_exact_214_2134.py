"""Regression: research/work-items/RE-001-locked-ticker-read-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-locked-ticker-read-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'cleanup_a0.txt', 'cleanup_a8.txt', 'dispatch.tsv', 'export_excerpts.py', 'frames.txt', 'histogram_builder.txt', 'landing_pad.txt', 'locked_histogram_text.txt', 'locked_percentiles.txt', 'locked_ticker.txt', 'mutex_lock.txt', 'mutex_unlock.txt', 'records.json', 'relocations.txt', 'ticker_getter.txt', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
