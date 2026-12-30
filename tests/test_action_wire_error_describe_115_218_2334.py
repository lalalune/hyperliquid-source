"""Regression: test_action_wire_error_describe_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_action_wire_error_describe_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/errs/Cargo.toml', 'harness/errs/src/lib.rs', 'harness/msgs/Cargo.toml', 'harness/msgs/src/lib.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
