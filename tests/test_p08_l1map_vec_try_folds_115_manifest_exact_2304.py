"""Regression: test_p08_l1map_vec_try_folds_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_p08_l1map_vec_try_folds_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json', 'register.py', 'rust-toolchain.toml', 'src/bin/l1map_copies_f64_row_folds.rs', 'src/bin/l1map_copies_nested_row.rs', 'src/bin/l1map_copies_nested_row_b12.rs', 'src/bin/l1map_copies_two_b12_row_folds.rs', 'src/bin/l1map_copies_vec_try_folds.rs', 'src/bin/l1map_copies_w6_pair_f64_row_folds.rs']", src)
if __name__ == "__main__":
    unittest.main()
