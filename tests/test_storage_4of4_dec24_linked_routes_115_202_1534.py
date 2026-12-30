"""Regression: test_storage_4of4_dec24_linked_routes_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_storage_4of4_dec24_linked_routes_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/backend/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/daily_liner.rs', 'harness/base/src/lib.rs', 'harness/base/src/liner.rs', 'harness/calendar/Cargo.toml', 'harness/calendar/lib.rs', 'harness/db/Cargo.toml', 'harness/db/src/db_hub.rs', 'harness/db/src/kinds.rs', 'harness/db/src/lib.rs', 'harness/db/src/release.rs', 'harness/db/src/routes.rs', 'harness/db/src/users.rs', 'harness/release/Cargo.toml', 'harness/release/lib.rs', 'harness/release/users.rs', 'harness/tables/Cargo.toml', 'harness/tables/lib.rs', 'harness/tables/users.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
