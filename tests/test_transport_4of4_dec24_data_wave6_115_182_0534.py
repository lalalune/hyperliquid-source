"""Regression: test_transport_4of4_dec24_data_wave6_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_4of4_dec24_data_wave6_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'compiled.bin', 'harness/named-fields/Cargo.lock', 'harness/named-fields/Cargo.toml', 'harness/named-fields/jem_shim.rs', 'harness/named-fields/main.rs', 'harness/named-fields/save/Cargo.toml', 'harness/named-fields/save/lib.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
