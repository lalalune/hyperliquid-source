"""Regression: test_wave20_unattributed_b_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_wave20_unattributed_b_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['./README.md', './bodies.bin', './census.py', './generators/gen_coll.py', './generators/gen_drops.py', './generators/gen_drops2.py', './generators/gen_probe.py', './harness/Cargo.lock', './harness/Cargo.toml', './harness/bin_w20/Cargo.toml', './harness/bin_w20/src/main.rs', './harness/lib_coll1/Cargo.toml', './harness/lib_coll2/Cargo.toml', './harness/lib_coll2/src/lib.rs', './harness/lib_probe/Cargo.toml', './harness/lib_probe/src/gen.rs', './harness/lib_probe/src/gen_drops2.rs', './harness/lib_probe/src/lib.rs', './harness/lib_w20/Cargo.toml', './harness/lib_w20/src/drops.rs', './harness/lib_w20/src/gen_drops.rs', './harness/lib_w20/src/lib.rs', './licenses.json', './windows.json']", src)
if __name__ == "__main__":
    unittest.main()
