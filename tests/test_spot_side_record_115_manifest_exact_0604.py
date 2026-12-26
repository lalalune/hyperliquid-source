"""Regression: test_spot_side_record_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_spot_side_record_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'cases.json', 'harness/.cargo/config.toml', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/jemalloc.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'harness/src/record.rs', 'harness/src/state.rs', 'offline.log', 'records.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
