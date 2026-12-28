"""Regression: test_rust_vendor_wave8_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_rust_vendor_wave8_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'w8a_sort_grid/Cargo.lock', 'w8a_sort_grid/Cargo.toml', 'w8a_sort_grid/src/main.rs', 'w8b_btree_layout_copy/Cargo.lock', 'w8b_btree_layout_copy/Cargo.toml', 'w8b_btree_layout_copy/src/main.rs', 'w8c_btree_layout_drop_and_deque/Cargo.lock', 'w8c_btree_layout_drop_and_deque/Cargo.toml', 'w8c_btree_layout_drop_and_deque/src/main.rs', 'w8d_hashbrown_indexmap_foldhash/Cargo.lock', 'w8d_hashbrown_indexmap_foldhash/Cargo.toml', 'w8d_hashbrown_indexmap_foldhash/src/main.rs', 'w8e_btree_from_iter_mega/Cargo.lock', 'w8e_btree_from_iter_mega/Cargo.toml', 'w8e_btree_from_iter_mega/src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
