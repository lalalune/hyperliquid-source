"""Regression: test_thinlto_wave2_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_thinlto_wave2_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'w2a/Cargo.lock', 'w2a/Cargo.toml', 'w2a/src/main.rs', 'w2b/Cargo.lock', 'w2b/Cargo.toml', 'w2b/src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
