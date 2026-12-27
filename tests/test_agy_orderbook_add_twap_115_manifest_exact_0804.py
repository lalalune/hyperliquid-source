"""Regression: test_agy_orderbook_add_twap_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_agy_orderbook_add_twap_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/exchange/Cargo.toml', 'harness/exchange/src/lib.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/src/main.rs', 'placed.bin', 'rebuilt.bin', 'records.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
