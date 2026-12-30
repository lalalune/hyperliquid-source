"""Regression: research/work-items/RE-001-chain-dispatch-notifier-1bca30-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-chain-dispatch-notifier-1bca30-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'caller.txt', 'callers.tsv', 'census.py', 'export_excerpts.py', 'framer.txt', 'frames.txt', 'landing.txt', 'main.txt', 'records.json', 'relocations.txt', 'site-61bcebd.txt', 'varint.txt', 'verify.py', 'walker.txt']", src)
if __name__ == "__main__":
    unittest.main()
