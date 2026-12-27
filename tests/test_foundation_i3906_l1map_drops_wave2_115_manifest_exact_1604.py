"""Regression: test_foundation_i3906_l1map_drops_wave2_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_i3906_l1map_drops_wave2_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/bin/Cargo.toml', 'crate/bin/src/main.rs', 'crate/lib/Cargo.toml', 'crate/lib/src/lib.rs', 'evidence.md', 'target_specs.json', 'verify.py', 'verify_result.json']", src)
if __name__ == "__main__":
    unittest.main()
