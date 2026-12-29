"""Regression: test_fees_i3913_credit_logic_wave1_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_fees_i3913_credit_logic_wave1_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/credit_stubs/Cargo.toml', 'harness/credit_stubs/src/lib.rs', 'harness/fees_credit/Cargo.toml', 'harness/fees_credit/src/lib.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
