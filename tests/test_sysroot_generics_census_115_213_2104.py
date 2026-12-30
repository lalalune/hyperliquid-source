"""Regression: test_sysroot_generics_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_sysroot_generics_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'gen_harness.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/sg_bin/Cargo.toml', 'harness/sg_bin/src/main.rs', 'harness/sg_lib/Cargo.toml', 'harness/sg_lib/src/lib.rs', 'lib_template.rs']", src)
if __name__ == "__main__":
    unittest.main()
