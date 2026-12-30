"""Regression: research/work-items/RE-001-sibling-driver-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-sibling-driver-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'census.py', 'export_excerpts.py', 'frames.txt', 'function_0x5f127b0.txt', 'function_0x5f127f6.txt', 'function_0x5f14090.txt', 'function_0x5f140c0.txt', 'function_0x605e860.txt', 'records.json', 'relocations.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
