"""Regression: test_i3929_rmp_owned_writer_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i3929_rmp_owned_writer_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/o0n/Cargo.toml', 'harness/o0n/src/lib.rs', 'harness/o0t/Cargo.toml', 'harness/o0t/src/lib.rs', 'harness/o1n/Cargo.toml', 'harness/o1n/src/lib.rs', 'harness/s0/Cargo.toml', 'harness/s0/src/lib.rs', 'harness/s1/Cargo.toml', 'harness/s1/src/lib.rs', 'harness/s2/Cargo.toml', 'harness/s2/src/lib.rs', 'harness/s3/Cargo.toml', 'harness/s3/src/lib.rs', 'harness/s4/Cargo.toml', 'harness/s4/src/lib.rs', 'harness/s5/Cargo.toml', 'harness/s5/src/lib.rs', 'harness/src/main.rs', 'harness/vals/Cargo.toml', 'harness/vals/src/lib.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
