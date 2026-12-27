"""Regression: test_agy_risk_position_b1_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_agy_risk_position_b1_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/ext/Cargo.toml', 'crate/ext/src/lib.rs', 'crate/src/bin/pos_merge.rs', 'crate/src/bin/pos_rmp.rs', 'crate/src/lib.rs', 'offline.log', 'records.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
