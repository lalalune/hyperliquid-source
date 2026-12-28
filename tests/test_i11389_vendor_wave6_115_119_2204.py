"""Regression: test_i11389_vendor_wave6_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i11389_vendor_wave6_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b_pair/Cargo.toml', 'harness/b_pair/src/main.rs', 'harness/b_sj/Cargo.toml', 'harness/b_sj/src/main.rs', 'harness/b_vec/Cargo.toml', 'harness/b_vec/src/main.rs', 'harness/l_pair/Cargo.toml', 'harness/l_pair/src/lib.rs', 'harness/l_sj/Cargo.toml', 'harness/l_sj/src/lib.rs', 'harness/l_vec/Cargo.toml', 'harness/l_vec/src/lib.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
