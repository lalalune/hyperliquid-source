"""Regression: test_first_party_ws_thinlto_wave1_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_first_party_ws_thinlto_wave1_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_fp/Cargo.toml', 'harness/bin_fp/src/main.rs', 'harness/lib_fp/Cargo.toml', 'harness/lib_fp/src/lib.rs', 'licenses.json', 'verify.py', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
