"""Regression: test_foundation_base_s3_mv_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_base_s3_mv_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'functions.json', 'harness/backend.rs', 'harness/base.rs', 'harness/bound.rs', 'harness/deps/Cargo.lock', 'harness/deps/Cargo.toml', 'harness/deps/src/lib.rs', 'harness/driver.rs', 'harness/src/cadence.rs', 'harness/src/curl.rs', 'harness/src/shell.rs', 'harness/src/sleep_retry.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
