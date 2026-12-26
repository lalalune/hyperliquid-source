"""Regression: test_exchange_i3919_btreemap_from_iter_wave6_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_exchange_i3919_btreemap_from_iter_wave6_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'Cargo.toml', 'Cargo.lock', 'dep/Cargo.toml', 'dep/src/lib.rs', 'app/Cargo.toml', 'app/src/lib.rs', 'app/src/main.rs', 'verify.py', 'README.md', 'unlinked.bin', 'placed.bin', 'comparison.json'}", src)

if __name__ == "__main__":
    unittest.main()
