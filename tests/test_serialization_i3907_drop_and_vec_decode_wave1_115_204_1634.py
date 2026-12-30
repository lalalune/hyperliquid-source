"""Regression: test_serialization_i3907_drop_and_vec_decode_wave1_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_serialization_i3907_drop_and_vec_decode_wave1_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'README.md', 'app_cgu1.rs', 'app_cgu2.rs', 'app_dec633.rs', 'bincode_fork.rs', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json', 'types_crate.rs']", src)
if __name__ == "__main__":
    unittest.main()
