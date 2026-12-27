"""Regression: test_info_api_i3921_save_l4_wrappers_and_ctor_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_info_api_i3921_save_l4_wrappers_and_ctor_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/l4_bin/Cargo.toml', 'harness/l4_bin/src/main.rs', 'harness/l4_lib/Cargo.toml', 'harness/l4_lib/src/lib.rs'}", src)

if __name__ == "__main__":
    unittest.main()
