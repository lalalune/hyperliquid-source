"""Regression: test_transport_4of4_dec24_data_wave3_115.py must not false-pass on a duplicated manifest entry."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_4of4_dec24_data_wave3_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'compiled.bin', 'harness/b-write-sampling/Cargo.lock', 'harness/b-write-sampling/Cargo.toml', 'harness/elf-rmp-struct-readers/Cargo.lock', 'harness/elf-rmp-struct-readers/Cargo.toml', 'harness/rate-reload/Cargo.lock', 'harness/rate-reload/Cargo.toml', 'harness/receive-select/Cargo.lock', 'harness/receive-select/Cargo.toml', 'harness/shared-encode/Cargo.lock', 'harness/shared-encode/Cargo.toml', 'harness/visitor-placement/Cargo.lock', 'harness/visitor-placement/Cargo.toml', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
