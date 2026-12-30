"""Regression: test_btree_once_wave2_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_btree_once_wave2_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_bo/Cargo.toml', 'harness/bin_bo/src/main.rs', 'harness/lib_bo/Cargo.toml', 'harness/lib_bo/src/btree2.rs', 'harness/lib_bo/src/lib.rs', 'harness/lib_bo/src/once_tl.rs', 'harness/lib_bo/src/sort2.rs', 'licenses.json']", src)
if __name__ == "__main__":
    unittest.main()
