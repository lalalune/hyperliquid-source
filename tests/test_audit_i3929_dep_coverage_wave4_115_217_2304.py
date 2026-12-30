"""Regression: test_audit_i3929_dep_coverage_wave4_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_audit_i3929_dep_coverage_wave4_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_a/Cargo.toml', 'harness/bin_a/src/main.rs', 'harness/bin_b/Cargo.toml', 'harness/bin_b/src/main.rs', 'harness/lib_p/Cargo.toml', 'harness/lib_p/src/lib.rs', 'licenses.json']", src)
if __name__ == "__main__":
    unittest.main()
