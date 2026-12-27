"""Regression: test_l1map_serialize_s208_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_l1map_serialize_s208_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'compare.py', 'comparison.json', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/b/Cargo.toml', 'crate/b/src/main.rs', 'crate/l/Cargo.toml', 'crate/l/src/lib.rs', 'offline.log', 'unlinked.bin']", src)
if __name__ == "__main__":
    unittest.main()
