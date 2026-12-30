"""Regression: test_transport_4of4_dec24_data_wave7_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_4of4_dec24_data_wave7_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'compiled.bin', 'harness/local-semaphore/Cargo.lock', 'harness/local-semaphore/Cargo.toml', 'harness/local-semaphore/src/lib.rs', 'harness/local-semaphore/src/main.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
