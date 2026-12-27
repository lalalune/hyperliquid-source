"""Regression: test_wave20_serde_core_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_wave20_serde_core_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_sc/Cargo.toml', 'harness/bin_sc/src/main.rs', 'harness/lib_sc/Cargo.toml', 'harness/lib_sc/src/lib.rs', 'licenses.json', 'windows.json']", src)

if __name__ == "__main__":
    unittest.main()
