"""Regression: test_alloc_src_locations_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_alloc_src_locations_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'locations.py', 'offline.log', 'probe-src/library/alloc/src/borrow.rs', 'probe-src/library/alloc/src/collections/btree/map.rs', 'probe-src/library/alloc/src/collections/btree/map/entry.rs', 'probe-src/library/alloc/src/collections/btree/navigate.rs', 'probe-src/library/alloc/src/collections/btree/node.rs', 'probe-src/library/alloc/src/collections/btree/search.rs', 'probe-src/library/alloc/src/collections/vec_deque/mod.rs', 'probe-src/library/alloc/src/fmt.rs', 'probe-src/library/alloc/src/lib.rs', 'probe-src/library/alloc/src/raw_vec/mod.rs', 'probe-src/library/alloc/src/slice.rs', 'probe-src/library/alloc/src/str.rs', 'probe-src/library/alloc/src/string.rs', 'probe-src/library/alloc/src/sync.rs', 'probe-src/library/alloc/src/vec/mod.rs', 'probe-src/library/alloc/src/vec/spec_from_iter_nested.rs', 'probe.bin', 'records.json', 'target.json']", src)
if __name__ == "__main__":
    unittest.main()
