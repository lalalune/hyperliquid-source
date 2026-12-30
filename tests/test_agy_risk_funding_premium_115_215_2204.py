"""Regression: test_agy_risk_funding_premium_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_agy_risk_funding_premium_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/hl_base/Cargo.toml', 'harness/hl_base/src/lib.rs', 'harness/src/main.rs', 'placed.bin', 'rebuilt.bin', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
