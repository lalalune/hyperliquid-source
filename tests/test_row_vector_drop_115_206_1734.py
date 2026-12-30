"""Regression: test_row_vector_drop_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_row_vector_drop_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/app/Cargo.lock', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/jem_alloc/Cargo.toml', 'harness/jem_alloc/src/lib.rs', 'harness/jem_sys/Cargo.toml', 'harness/jem_sys/src/lib.rs', 'harness/rows/Cargo.toml', 'harness/rows/src/lib.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
