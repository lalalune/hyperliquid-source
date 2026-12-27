"""Regression: test_action_dispatch_logic_byte_matches_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_action_dispatch_logic_byte_matches_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/ad_res_unit/Cargo.toml', 'harness/ad_res_unit/src/main.rs', 'harness/ad_res_unit/src/other.rs', 'harness/ad_val_ref/Cargo.toml', 'harness/ad_val_ref/src/main.rs', 'harness/ad_val_ref/src/other.rs', 'harness/eq_lib/Cargo.toml', 'harness/eq_lib/src/lib.rs', 'licenses.json', 'records.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
