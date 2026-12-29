"""Regression: test_quote_fee_payer_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_quote_fee_payer_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/jemalloc.rs', 'harness/l1/src/amounts.rs', 'harness/l1/src/error.rs', 'harness/l1/src/fee.rs', 'harness/l1/src/l1_map.rs', 'harness/l1/src/ledger.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/quote.rs', 'harness/l1/src/spot_meta.rs', 'harness/top.rs', 'offline.log', 'rebuild_match.py', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
