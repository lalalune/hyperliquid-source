"""Regression: test_serde_core_visitor_defaults_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_serde_core_visitor_defaults_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness_main/Cargo.lock', 'harness_main/Cargo.toml', 'harness_main/src/main.rs', 'harness_structs/Cargo.lock', 'harness_structs/Cargo.toml', 'harness_structs/src/main.rs', 'licenses.json']", src)
if __name__ == "__main__":
    unittest.main()
