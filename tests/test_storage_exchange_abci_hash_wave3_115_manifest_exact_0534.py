"""Regression: test_storage_exchange_abci_hash_wave3_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_storage_exchange_abci_hash_wave3_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'app.rs', 'base_crate.rs', 'bodies.bin', 'exchange_abci_hash.rs', 'jem_shim.rs', 'offline.log', 'rebuild.py', 'records.json'}", src)

if __name__ == "__main__":
    unittest.main()
