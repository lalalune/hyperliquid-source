"""Regression: test_orderbook_book_locations_3915_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_orderbook_book_locations_3915_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/l1/Cargo.toml', 'probe-src/l1/src/book/book/impl_insert_order.rs', 'probe-src/l1/src/book/book/mod.rs', 'probe-src/l1/src/book/book_orders.rs', 'probe-src/l1/src/book/level.rs', 'probe-src/l1/src/books.rs', 'probe-src/l1/src/lib.rs', 'probe-src/l1/src/slab/slab.rs', 'probe.bin', 'records.json', 'target.json']", src)
if __name__ == "__main__":
    unittest.main()
