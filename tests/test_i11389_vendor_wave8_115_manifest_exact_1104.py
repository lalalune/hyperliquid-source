"""Regression: test_i11389_vendor_wave8_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i11389_vendor_wave8_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b_fc/Cargo.toml', 'harness/b_fc/src/main.rs', 'harness/b_sc/Cargo.toml', 'harness/b_sc/src/main.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
