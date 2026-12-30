"""Regression: research/work-items/RE-001-async-duration-step-2f760-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-async-duration-step-2f760-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'builder.txt', 'callers.tsv', 'census.py', 'export_excerpts.py', 'formatter.txt', 'frames.txt', 'guards.txt', 'main.txt', 'records.json', 'reference.rs', 'relocations.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
