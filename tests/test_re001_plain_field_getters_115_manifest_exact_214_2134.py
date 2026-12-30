"""Regression: research/work-items/RE-001-plain-field-getters-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-plain-field-getters-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'census.py', 'export_excerpts.py', 'frames.txt', 'function_0x5eeb250.txt', 'function_0x5eeb270.txt', 'function_0x5eeb2f0.txt', 'function_0x5eeb320.txt', 'function_0x5eeb350.txt', 'function_0x5eeb380.txt', 'records.json', 'relocations.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
