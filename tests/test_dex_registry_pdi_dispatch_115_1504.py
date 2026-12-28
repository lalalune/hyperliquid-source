"""Regression: test_dex_registry_pdi_dispatch_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_dex_registry_pdi_dispatch_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'clearinghouses.rs', 'main.rs', 'offline.log', 'rebuild.py', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
