"""Regression: test_foundation_l1map_insert_wave4_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_l1map_insert_wave4_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json', 'rust-toolchain.toml', 'src/l1_map.rs', 'src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
