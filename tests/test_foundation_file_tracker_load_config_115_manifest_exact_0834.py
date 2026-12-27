"""Regression: test_foundation_file_tracker_load_config_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_foundation_file_tracker_load_config_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'functions.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/base/Cargo.toml', 'harness/base/src/build_mode.rs', 'harness/base/src/file_mod_time_tracker.rs', 'harness/base/src/file_reader.rs', 'harness/base/src/lib.rs', 'harness/base/src/time.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
