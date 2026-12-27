"""Regression: test_node115_state_load_result_drop must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_state_load_result_drop.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/rust-toolchain.toml', 'harness/src/bin/state_drop_bin.rs', 'harness/src/l1_map.rs', 'harness/src/lib.rs', 'plan.json']", src)
if __name__ == "__main__":
    unittest.main()
