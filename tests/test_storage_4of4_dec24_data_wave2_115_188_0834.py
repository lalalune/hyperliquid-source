"""Regression: test_storage_4of4_dec24_data_wave2_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_storage_4of4_dec24_data_wave2_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'compiled.bin', 'harness/checkpoint-savep/Cargo.lock', 'harness/checkpoint-savep/Cargo.toml', 'harness/db-shard-guards/Cargo.lock', 'harness/db-shard-guards/Cargo.toml', 'harness/evm-restore-preflight/Cargo.lock', 'harness/evm-restore-preflight/Cargo.toml', 'harness/restore-mode-dispatch/Cargo.lock', 'harness/restore-mode-dispatch/Cargo.toml', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
