"""Regression: test_dep_revm_optional_cfg_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_dep_revm_optional_cfg_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'REVM-INTERPRETER-LICENSE-MIT', 'bodies.bin', 'build.sh', 'census.py', 'cfgflags.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_revm/Cargo.toml', 'harness/bin_revm/src/main.rs', 'harness/lib_revm/Cargo.toml', 'harness/lib_revm/examples/cfgfields.rs', 'harness/lib_revm/examples/layout.rs', 'harness/lib_revm/src/lib.rs', 'offline.log', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
