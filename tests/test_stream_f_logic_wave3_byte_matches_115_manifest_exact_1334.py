"""Regression: test_stream_f_logic_wave3_byte_matches_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_stream_f_logic_wave3_byte_matches_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/mybin/Cargo.toml', 'harness/mybin/src/main.rs', 'harness/mylib/Cargo.toml', 'harness/mylib/src/lib.rs', 'licenses.json', 'records.json', 'small.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
