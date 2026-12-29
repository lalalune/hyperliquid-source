"""Regression: test_storage_i3910_dec24_route_release_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_storage_i3910_dec24_route_release_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/db/Cargo.toml', 'harness/db/jem_shim.rs', 'harness/db/lib.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'placed.bin', 'proposed-window.json', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
