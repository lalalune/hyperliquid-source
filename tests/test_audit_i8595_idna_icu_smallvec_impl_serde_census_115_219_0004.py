"""Regression: test_audit_i8595_idna_icu_smallvec_impl_serde_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_audit_i8595_idna_icu_smallvec_impl_serde_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_conc/Cargo.toml', 'harness/bin_conc/src/main.rs', 'harness/lib_conc/Cargo.toml', 'harness/lib_conc/src/lib.rs', 'licenses.json', 'offline.log', 'replay-4e1c600/README.md', 'replay-4e1c600/after.log', 'replay-4e1c600/before.log', 'replay-4e1c600/static.log']", src)
if __name__ == "__main__":
    unittest.main()
