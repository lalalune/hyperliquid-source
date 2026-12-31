"""Regression: test_agy_assets_batch1_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_agy_assets_batch1_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'crates/deployer_filter/Cargo.lock', 'crates/deployer_filter/Cargo.toml', 'crates/deployer_filter/src/lib.rs', 'crates/enum_drop/Cargo.lock', 'crates/enum_drop/Cargo.toml', 'crates/enum_drop/src/lib.rs', 'crates/fresh_px/Cargo.lock', 'crates/fresh_px/Cargo.toml', 'crates/fresh_px/src/lib.rs', 'crates/rmp_record/Cargo.lock', 'crates/rmp_record/Cargo.toml', 'crates/rmp_record/src/main.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
