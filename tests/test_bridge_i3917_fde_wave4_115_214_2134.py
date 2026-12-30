"""Regression: test_bridge_i3917_fde_wave4_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_i3917_fde_wave4_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bridge_w4_harness/Cargo.lock', 'bridge_w4_harness/Cargo.toml', 'bridge_w4_harness/base_stub/Cargo.toml', 'bridge_w4_harness/base_stub/src/lib.rs', 'bridge_w4_harness/main_stub/Cargo.toml', 'bridge_w4_harness/main_stub/src/bin/w4_a.rs', 'bridge_w4_harness/main_stub/src/bin/w4_b.rs', 'comparison.json', 'placed.bin', 'unlinked.bin', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
