"""Regression: test_action_dispatch_i3924_user_result_rmp_serialize_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_action_dispatch_i3924_user_result_rmp_serialize_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'README.md', 'rebuilt.hex', 'records.json', 'verify.py', 'withdrawn.json'}", src)

if __name__ == "__main__":
    unittest.main()
