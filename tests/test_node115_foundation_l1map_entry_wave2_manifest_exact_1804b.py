"""Regression: test_node115_foundation_l1map_entry_wave2 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_foundation_l1map_entry_wave2.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/lib.rs', 'offline.log', 'replay.py', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
