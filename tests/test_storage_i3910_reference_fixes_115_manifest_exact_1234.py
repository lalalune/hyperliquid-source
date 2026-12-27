"""Regression: test_storage_i3910_reference_fixes_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_storage_i3910_reference_fixes_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/build_mode.rs', 'harness/base/src/fu.rs', 'harness/base/src/lib.rs', 'harness/base/src/limited.rs', 'harness/base/src/shell.rs', 'harness/base/src/static_config.rs', 'harness/base/src/word.rs', 'harness/db/src/db_home.rs', 'harness/db/src/db_hub.rs', 'harness/home_main.rs', 'harness/hub_main.rs', 'harness/json_err_main.rs', 'harness/shards/Cargo.toml', 'harness/shards/src/lib.rs', 'offline.log', 'records.json', 'verify.py']", src)

if __name__ == "__main__":
    unittest.main()
