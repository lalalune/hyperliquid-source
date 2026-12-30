"""Regression: test_foundation_i3906_address_set_and_build_mode_debug_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_i3906_address_set_and_build_mode_debug_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/addr_set/Cargo.toml', 'probe/addr_set/src/lib.rs', 'probe/build_mode/Cargo.toml', 'probe/build_mode/src/lib.rs', 'probe/crate_enum/Cargo.toml', 'probe/crate_enum/src/lib.rs', 'probe/driver/Cargo.toml', 'probe/driver/src/main.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
