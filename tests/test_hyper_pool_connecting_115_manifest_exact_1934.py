"""Regression: test_hyper_pool_connecting_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_hyper_pool_connecting_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/f16-body-cgu2/Cargo.lock', 'harness/f16-body-cgu2/Cargo.toml', 'harness/f16-body-cgu2/bin_h/Cargo.toml', 'harness/f16-body-cgu2/bin_h/src/main.rs', 'harness/f16-body-cgu2/lib_h/Cargo.toml', 'harness/f16-body-cgu2/lib_h/src/lib.rs', 'licenses.json', 'offline.log', 'reproduce.py', 'sweep.log']", src)
if __name__ == "__main__":
    unittest.main()
