"""Regression: test_storage_i3910_reference_fixes_wave2_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_storage_i3910_reference_fixes_wave2_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'comparison.json', 'harness/evm-open/Cargo.lock', 'harness/evm-open/Cargo.toml', 'harness/evm-open/cache/Cargo.toml', 'harness/evm-open/cache/cache.rs', 'harness/evm-open/db/Cargo.toml', 'harness/evm-open/db/src/lib.rs', 'harness/evm-open/db/src/main.rs', 'harness/evm-open/db/src/owned_db_home.rs', 'harness/evm-open/db/src/rocks_db.rs', 'harness/evm-open/weight.sh', 'harness/rocks-sys/Cargo.toml', 'harness/rocks-sys/src/lib.rs', 'harness/table-entry/Cargo.lock', 'harness/table-entry/Cargo.toml', 'harness/table-entry/table_app/Cargo.toml', 'harness/table-entry/table_app/src/lib.rs', 'harness/table-entry/table_lib/Cargo.toml', 'harness/table-entry/table_lib/src/lib.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
