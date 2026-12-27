"""Regression: test_thinlto_std_vendor_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_thinlto_std_vendor_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'sv1/Cargo.lock', 'sv1/Cargo.toml', 'sv1/src/main.rs', 'sv2/Cargo.lock', 'sv2/Cargo.toml', 'sv2/src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
