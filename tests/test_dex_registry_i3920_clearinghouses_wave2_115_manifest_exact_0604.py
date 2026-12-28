"""Regression: test_dex_registry_i3920_clearinghouses_wave2_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_dex_registry_i3920_clearinghouses_wave2_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'app/Cargo.toml', 'app/src/main.rs', 'bodies.bin', 'ext/Cargo.toml', 'ext/src/lib.rs', 'verify.py', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
