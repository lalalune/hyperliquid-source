"""Regression: test_thinlto_wave5_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_thinlto_wave5_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'w5_btree/Cargo.lock', 'w5_btree/Cargo.toml', 'w5_btree/src/main.rs', 'w5_serde_http/Cargo.lock', 'w5_serde_http/Cargo.toml', 'w5_serde_http/src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
