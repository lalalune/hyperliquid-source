"""Regression: test_assets_bole_settle_leg_2c62590_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_assets_bole_settle_leg_2c62590_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'body.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/l1_map/entry.rs', 'harness/base/src/l1_map/mod.rs', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/l1/src/settle.rs', 'offline.log', 'records.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
