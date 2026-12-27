"""Regression: test_chrono_uint_wave18_census_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_chrono_uint_wave18_census_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'bodies.bin', 'census.json', 'census.py', 'harness/bin_w18/Cargo.toml', 'harness/bin_w18/src/main.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/lib_w18/Cargo.toml', 'harness/lib_w18/src/lib.rs', 'licenses.json', 'README.md'}", src)

if __name__ == "__main__":
    unittest.main()
