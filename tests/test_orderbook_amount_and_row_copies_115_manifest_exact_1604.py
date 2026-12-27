"""Regression: test_orderbook_amount_and_row_copies_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_orderbook_amount_and_row_copies_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/exchange/Cargo.toml', 'harness/exchange/src/amount.rs', 'harness/exchange/src/lib.rs', 'harness/exchange/src/state.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/error.rs', 'harness/l1/src/l1_map.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/spot_meta.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'verify.py']", src)
        self.assertIn("['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'harness/src/orders.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
