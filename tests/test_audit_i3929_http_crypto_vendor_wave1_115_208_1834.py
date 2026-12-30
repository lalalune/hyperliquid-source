"""Regression: test_audit_i3929_http_crypto_vendor_wave1_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_audit_i3929_http_crypto_vendor_wave1_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/crate_a/Cargo.toml', 'harness/crate_a/src/lib.rs', 'harness/crate_a/src/main.rs', 'harness/crate_b/Cargo.toml', 'harness/crate_b/src/lib.rs', 'harness/crate_b/src/main.rs', 'licenses.json', 'offline.log']", src)
if __name__ == "__main__":
    unittest.main()
