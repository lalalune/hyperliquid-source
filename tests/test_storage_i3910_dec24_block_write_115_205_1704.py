"""Regression: test_storage_i3910_dec24_block_write_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_storage_i3910_dec24_block_write_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/jem_shim.rs', 'harness/app/main.rs', 'harness/row/src/lib.rs', 'harness/row/src/put.rs', 'harness/serializer/lib.rs', 'harness/table/src/clock.rs', 'harness/table/src/lib.rs', 'harness/table/src/rocksdb.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
