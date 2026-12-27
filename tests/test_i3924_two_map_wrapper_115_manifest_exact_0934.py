"""Regression: test_i3924_two_map_wrapper_115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_i3924_two_map_wrapper_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/ext/Cargo.toml', 'crate/ext/src/l1_map.rs', 'crate/ext/src/lib.rs', 'crate/src/main.rs', 'offline.log', 'records.json', 'spec.json', 'verify.py']", src)

if __name__ == "__main__":
    unittest.main()
