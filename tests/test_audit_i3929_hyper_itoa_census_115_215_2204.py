"""Regression: test_audit_i3929_hyper_itoa_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_audit_i3929_hyper_itoa_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness-h1/Cargo.lock', 'harness-h1/Cargo.toml', 'harness-h1/src/lib.rs', 'harness-h1/src/main.rs', 'harness-hf/Cargo.lock', 'harness-hf/Cargo.toml', 'harness-hf/src/lib.rs', 'harness-hf/src/main.rs', 'nonreloc_diff.py', 'offline.log']", src)
if __name__ == "__main__":
    unittest.main()
