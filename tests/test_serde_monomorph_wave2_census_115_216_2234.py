"""Regression: test_serde_monomorph_wave2_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_serde_monomorph_wave2_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'family_meta.json', 'licenses.json', 'w2_e0/Cargo.lock', 'w2_e0/Cargo.toml', 'w2_e0/src/main.rs', 'w2_e1/Cargo.lock', 'w2_e1/Cargo.toml', 'w2_e1/src/main.rs', 'w2_e2/Cargo.lock', 'w2_e2/Cargo.toml', 'w2_e2/src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
