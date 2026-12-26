"""Regression: test_agy_evm_b1_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_agy_evm_b1_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'verify.py', 'body.bin', 'records.json', 'harness/Cargo.toml', 'harness/Cargo.lock', 'harness/src/main.rs', 'harness/helper/Cargo.toml', 'harness/helper/src/lib.rs'}", src)

if __name__ == "__main__":
    unittest.main()
