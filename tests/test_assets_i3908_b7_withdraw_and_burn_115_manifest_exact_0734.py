"""Regression: test_assets_i3908_b7_withdraw_and_burn_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_assets_i3908_b7_withdraw_and_burn_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/burn.rs', 'harness/l1/src/err.rs', 'harness/l1/src/ledger.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/names.rs', 'harness/l1/src/qtys/impl_ntl.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/totals.rs', 'harness/l1/src/volume.rs', 'harness/l1/src/withdraw.rs', 'offline.log', 'windows.json', 'harness/l1/src/spot_meta.rs'}", src)

if __name__ == "__main__":
    unittest.main()
