"""Regression: test_assets_i3908_p02z_claim_rewards_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_assets_i3908_p02z_claim_rewards_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'bodies.bin', 'census.py', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/l1/Cargo.toml', 'harness/l1/src/claim.rs', 'harness/l1/src/error.rs', 'harness/l1/src/events.rs', 'harness/l1/src/ledger.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/names.rs', 'harness/l1/src/qtys/impl_ntl.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/spot_meta.rs', 'harness/l1/src/totals.rs', 'offline.log', 'README.md', 'windows.json', 'withdrawn.json'}", src)

if __name__ == "__main__":
    unittest.main()
