"""Regression: test_agy_action_dispatch_relocation_fields_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_agy_action_dispatch_relocation_fields_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'placed.bin', 'pre_promotion.json', 'prior_exact_copy_inputs.json', 'records.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
