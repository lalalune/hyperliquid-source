"""Regression: test_storage_i3910_const_hex_reference_fixes_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_storage_i3910_const_hex_reference_fixes_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/base/src/metrics.rs', 'harness/base/src/records.rs', 'harness/code_probe/Cargo.toml', 'harness/code_probe/src/main.rs', 'harness/frame_probe/Cargo.toml', 'harness/frame_probe/src/main.rs', 'offline.log', 'records.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
