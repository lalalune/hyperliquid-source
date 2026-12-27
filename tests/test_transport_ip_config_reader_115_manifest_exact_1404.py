"""Regression: test_transport_ip_config_reader_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_ip_config_reader_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'boundary/Cargo.toml', 'boundary/src/lib.rs', 'check.py', 'model/Cargo.toml', 'model/src/lib.rs', 'offline.log', 'rebuilt.hex', 'records.json', 'reload/Cargo.toml', 'reload/src/lib.rs', 'src/main.rs', 'variants.py']", src)
if __name__ == "__main__":
    unittest.main()
