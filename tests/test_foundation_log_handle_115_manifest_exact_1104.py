"""Regression: test_foundation_log_handle_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_foundation_log_handle_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../src/node115-base/src/log_settings.rs', 'Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'driver.rs', 'offline.log', 'records.json', 'rejected.json', 'table.bin', 'trace_log.py', 'verify.py']", src)

if __name__ == "__main__":
    unittest.main()
