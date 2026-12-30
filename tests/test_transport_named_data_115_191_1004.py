"""Regression: test_transport_named_data_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_named_data_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'compiled.bin', 'harness/lz4-locations/Cargo.lock', 'harness/lz4-locations/Cargo.toml', 'harness/lz4-locations/main.rs', 'harnesses.py', 'named.py', 'offline.log', 'owners.py', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
