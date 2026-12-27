"""Regression: test_serialization_encode_to_vec_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_serialization_encode_to_vec_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/batch.rs', 'harness/jem_shim.rs', 'harness/lib.rs', 'harness/wrappers.rs', 'offline.log', 'rebuild.py', 'records.json']", src)

if __name__ == "__main__":
    unittest.main()
