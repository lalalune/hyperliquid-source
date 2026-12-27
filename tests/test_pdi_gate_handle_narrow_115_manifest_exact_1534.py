"""Regression: test_pdi_gate_handle_narrow_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_pdi_gate_handle_narrow_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/err.rs', 'harness/base/src/lib.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/main.rs', 'harness/rust-toolchain.toml', 'narrow.py', 'offline.log']", src)
if __name__ == "__main__":
    unittest.main()
