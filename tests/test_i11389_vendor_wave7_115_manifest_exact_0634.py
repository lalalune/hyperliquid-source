"""Regression: test_i11389_vendor_wave7_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i11389_vendor_wave7_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b_joins/Cargo.toml', 'harness/b_joins/src/main.rs', 'harness/b_rayon/Cargo.toml', 'harness/b_rayon/src/fill.rs', 'harness/b_rayon/src/main.rs', 'harness/b_rayon/src/more.rs', 'harness/b_rayon/src/rows.rs', 'harness/b_rayon/src/weight.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
