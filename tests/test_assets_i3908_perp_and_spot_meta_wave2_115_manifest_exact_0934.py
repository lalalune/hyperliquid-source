"""Regression: test_assets_i3908_perp_and_spot_meta_wave2_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_assets_i3908_perp_and_spot_meta_wave2_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'assets_wave2.rs', 'bodies.bin', 'census.py', 'l1/src/perp_meta.rs', 'offline.log', 'windows.json']", src)

if __name__ == "__main__":
    unittest.main()
