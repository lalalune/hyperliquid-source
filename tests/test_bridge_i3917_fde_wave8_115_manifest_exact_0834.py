"""Regression: test_bridge_i3917_fde_wave8_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_bridge_i3917_fde_wave8_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bridge_w8_harness/Cargo.lock', 'bridge_w8_harness/Cargo.toml', 'bridge_w8_harness/base_bt/Cargo.toml', 'bridge_w8_harness/base_bt/src/lib.rs', 'bridge_w8_harness/base_pop/Cargo.toml', 'bridge_w8_harness/base_pop/src/lib.rs', 'bridge_w8_harness/btree_probe/Cargo.toml', 'bridge_w8_harness/btree_probe/src/bin/w8_btree.rs', 'bridge_w8_harness/pop_probe/Cargo.toml', 'bridge_w8_harness/pop_probe/src/bin/w8_pop.rs', 'comparison.json', 'placed.bin', 'unlinked.bin', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
