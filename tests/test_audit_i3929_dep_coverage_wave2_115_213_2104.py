"""Regression: test_audit_i3929_dep_coverage_wave2_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_audit_i3929_dep_coverage_wave2_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_cgu1/Cargo.toml', 'harness/bin_cgu1/src/main.rs', 'harness/bin_dw2/Cargo.toml', 'harness/bin_dw2/src/main.rs', 'harness/lib_dw2/Cargo.toml', 'harness/lib_dw2/src/lib.rs', 'harness/lib_dw2/src/tok_harness.rs', 'licenses.json', 'offline.log']", src)
if __name__ == "__main__":
    unittest.main()
