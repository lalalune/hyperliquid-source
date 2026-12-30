"""Regression: research/work-items/RE-001-twin-inner-queries-21f0-2760-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-twin-inner-queries-21f0-2760-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'bitset.txt', 'callers.tsv', 'census.py', 'export_excerpts.py', 'frame_deliver.txt', 'framer.txt', 'frames.txt', 'gate.txt', 'jump_table.tsv', 'limit_check.txt', 'records.json', 'relocations.txt', 'site-5d55451.txt', 'site-5d555b1.txt', 'twin_tag5.txt', 'twin_tag6.txt', 'varint.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
