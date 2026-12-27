"""Regression: test_constants_periodic_abci_statuses_caller_115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_constants_periodic_abci_statuses_caller_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'REPLAY-3929.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/abci_paths/Cargo.toml', 'harness/abci_paths/src/lib.rs', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/liner_date/Cargo.toml', 'harness/liner_date/src/lib.rs', 'harness/statuses/Cargo.toml', 'harness/statuses/src/lib.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'variants.py', 'verify.py']", src)

if __name__ == "__main__":
    unittest.main()
