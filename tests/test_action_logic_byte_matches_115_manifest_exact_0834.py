"""Regression: test_action_logic_byte_matches_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_action_logic_byte_matches_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'jem_serde/Cargo.lock', 'jem_serde/Cargo.toml', 'jem_serde/src/main.rs', 'licenses.json', 'records.json', 'std_logic/e2b_lib.rs', 'std_logic/main.rs', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
