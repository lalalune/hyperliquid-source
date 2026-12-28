"""Regression: test_fees_scaling_location_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_fees_scaling_location_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/l1/Cargo.toml', 'harness/l1/src/fees/compute.rs', 'harness/l1/src/fees/mod.rs', 'harness/l1/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'scaled.o', 'site.py']", src)
if __name__ == "__main__":
    unittest.main()
