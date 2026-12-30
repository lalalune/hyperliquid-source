"""Regression: test_assets_qtys_finite_clamp_scale_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_assets_qtys_finite_clamp_scale_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.py', 'harness/hl_alloc.rs', 'harness/hl_num.rs', 'harness/qtys.rs', 'offline.log', 'packet.json', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
