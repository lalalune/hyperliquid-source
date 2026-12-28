"""Regression: test_i3924_template_instance_slice_eq_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i3924_template_instance_slice_eq_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/base-types/Cargo.toml', 'crate/base-types/src/lib.rs', 'crate/rust-toolchain.toml', 'crate/src/action.rs', 'crate/src/bin/vote_ordering_probe.rs', 'crate/src/l1_map.rs', 'crate/src/lib.rs', 'offline.log', 'records.json', 'spec.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
