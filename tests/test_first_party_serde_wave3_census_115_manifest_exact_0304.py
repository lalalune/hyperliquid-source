"""Regression: test_first_party_serde_wave3_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_first_party_serde_wave3_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'family_meta.json', 'family_meta_aliases.json', 'harness_aliases/Cargo.lock', 'harness_aliases/Cargo.toml', 'harness_aliases/src/main.rs', 'harness_main/Cargo.lock', 'harness_main/Cargo.toml', 'harness_main/src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
