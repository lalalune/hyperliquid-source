"""Regression: test_p04_usdc_ntl_field_rmp_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_p04_usdc_ntl_field_rmp_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'census.json', 'census.py', 'controls.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/filler.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'harness/src/scale.rs', 'harness/src/state.rs', 'licenses.json', 'offline.log'}", src)

if __name__ == "__main__":
    unittest.main()
