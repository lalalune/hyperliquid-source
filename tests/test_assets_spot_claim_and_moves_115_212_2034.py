"""Regression: test_assets_spot_claim_and_moves_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_assets_spot_claim_and_moves_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/claim.rs', 'harness/l1/src/dex_registry/clearinghouses.rs', 'harness/l1/src/dex_registry/mod.rs', 'harness/l1/src/err.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/moves.rs', 'harness/l1/src/qtys/impl_ntl.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/rows.rs', 'harness/l1/src/small_map.rs', 'harness/l1/src/spot_meta.rs', 'harness/l1/src/state.rs', 'harness/names/Cargo.toml', 'harness/names/src/lib.rs', 'offline.log', 'unwind.log', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
