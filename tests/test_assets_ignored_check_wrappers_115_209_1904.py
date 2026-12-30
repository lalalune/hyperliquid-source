"""Regression: test_assets_ignored_check_wrappers_115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_assets_ignored_check_wrappers_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'census.json', 'offline.log', 'plan.json', 'src/lib.rs', 'src/tags.rs', 'wrappers.py']", src)
if __name__ == "__main__":
    unittest.main()
