"""Regression: test_assets_spot_balance_apply_delta_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_assets_spot_balance_apply_delta_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.py', 'compare.py', 'got_unwrap.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/l1/src/qtys/impl_wei.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/sb.rs', 'harness/l1/src/sbm.rs', 'harness/l1/src/spot_clearinghouse/mod.rs', 'harness/l1/src/spot_clearinghouse/types.rs', 'offline.log', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
