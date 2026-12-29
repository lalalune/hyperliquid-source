"""Regression: test_unmined_crates_wave19_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_unmined_crates_wave19_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_w19/Cargo.toml', 'harness/bin_w19/src/main.rs', 'harness/lib_w19/Cargo.toml', 'harness/lib_w19/src/lib.rs', 'licenses.json']", src)
if __name__ == "__main__":
    unittest.main()
