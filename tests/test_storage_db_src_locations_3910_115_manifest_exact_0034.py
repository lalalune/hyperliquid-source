"""Regression: test_storage_db_src_locations_3910_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_storage_db_src_locations_3910_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/db/Cargo.toml', 'probe-src/db/src/block_reader.rs', 'probe-src/db/src/db_home.rs', 'probe-src/db/src/db_hub.rs', 'probe-src/db/src/lib.rs', 'probe-src/db/src/owned_db_home.rs', 'probe-src/db/src/rocks_db.rs', 'probe.bin', 'records.json', 'target.json']", src)
if __name__ == "__main__":
    unittest.main()
