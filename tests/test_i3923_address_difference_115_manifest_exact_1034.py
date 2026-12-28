"""Regression: test_i3923_address_difference_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i3923_address_difference_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'harness/.gitignore', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base_stub/Cargo.toml', 'harness/base_stub/src/lib.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/main_stub/Cargo.toml', 'harness/main_stub/src/main.rs', 'plan.json', 'replay.py']", src)
if __name__ == "__main__":
    unittest.main()
