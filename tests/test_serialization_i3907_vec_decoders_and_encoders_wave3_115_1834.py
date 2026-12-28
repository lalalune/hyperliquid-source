"""Regression: test_serialization_i3907_vec_decoders_and_encoders_wave3_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_serialization_i3907_vec_decoders_and_encoders_wave3_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'app/Cargo.toml', 'app/src/main.rs', 'bincode_fork/Cargo.toml', 'bincode_fork/src/lib.rs', 'bodies.bin', 'rebuild.py', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
