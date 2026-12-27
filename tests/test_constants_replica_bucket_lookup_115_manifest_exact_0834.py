"""Regression: test_constants_replica_bucket_lookup_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_constants_replica_bucket_lookup_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/secrets/Cargo.toml', 'harness/secrets/src/lib.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
