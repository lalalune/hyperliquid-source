"""Regression: test_native_libs_wave3_tls_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_native_libs_wave3_tls_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'jemalloc061-stats-prof/Cargo.lock', 'jemalloc061-stats-prof/Cargo.toml', 'jemalloc061-stats-prof/src/lib.rs', 'licenses.json', 'rocksdb0210/Cargo.lock', 'rocksdb0210/Cargo.toml', 'rocksdb0210/src/lib.rs']", src)
if __name__ == "__main__":
    unittest.main()
