"""Regression: test_thinlto_wave3_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_thinlto_wave3_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'w3_alloy25/Cargo.lock', 'w3_alloy25/Cargo.toml', 'w3_alloy25/src/main.rs', 'w3_matrix/Cargo.lock', 'w3_matrix/Cargo.toml', 'w3_matrix/src/main.rs', 'w3_revm41/Cargo.lock', 'w3_revm41/Cargo.toml', 'w3_revm41/src/main.rs', 'w3cs/Cargo.lock', 'w3cs/Cargo.toml', 'w3cs/src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
