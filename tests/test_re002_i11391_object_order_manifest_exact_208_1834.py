"""Regression: research/work-items/RE-002-i11391-object-order/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11391-object-order/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'harness.json', 'harness.py', 'names.json', 'objects.json', 'objects.py', 'offline.log', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
