"""Regression: test_foundation_dupkey_visitors_p02_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_dupkey_visitors_p02_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/allocator-api2/Cargo.toml', 'harness/allocator-api2/src/lib.rs', 'harness/crate_a/Cargo.toml', 'harness/crate_a/src/lib.rs', 'harness/crate_a/src/main.rs', 'harness/crate_b/Cargo.toml', 'harness/crate_b/src/lib.rs', 'harness/crate_b/src/main.rs', 'offline.log', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
