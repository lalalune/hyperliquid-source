"""Regression: test_info_api_position_filter_closure_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_info_api_position_filter_closure_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'callers.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/mybin/Cargo.toml', 'harness/mybin/src/main.rs', 'harness/myerr/Cargo.toml', 'harness/myerr/src/lib.rs', 'harness/mylib/Cargo.toml', 'harness/mylib/src/lib.rs', 'offline.log', 'reproduce.py']", src)
if __name__ == "__main__":
    unittest.main()
