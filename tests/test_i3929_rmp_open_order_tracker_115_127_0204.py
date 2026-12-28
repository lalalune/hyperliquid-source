"""Regression: test_i3929_rmp_open_order_tracker_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i3929_rmp_open_order_tracker_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/s10/Cargo.toml', 'harness/s10/src/lib.rs', 'harness/s11/Cargo.toml', 'harness/s11/src/lib.rs', 'harness/s12/Cargo.toml', 'harness/s12/src/lib.rs', 'harness/src/main.rs', 'harness/vals/Cargo.toml', 'harness/vals/src/lib.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
