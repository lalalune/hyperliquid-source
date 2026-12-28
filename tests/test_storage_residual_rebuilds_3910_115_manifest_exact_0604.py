"""Regression: test_storage_residual_rebuilds_3910_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_storage_residual_rebuilds_3910_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'check.sh', 'controls.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/btmap/Cargo.toml', 'harness/btmap/src/lib.rs', 'harness/src/main.rs', 'licenses.json', 'offline.log']", src)
if __name__ == "__main__":
    unittest.main()
