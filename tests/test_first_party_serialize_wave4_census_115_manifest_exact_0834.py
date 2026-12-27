"""Regression: test_first_party_serialize_wave4_census_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_first_party_serialize_wave4_census_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'census.py', 'family_meta.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'records.json'}", src)

if __name__ == "__main__":
    unittest.main()
