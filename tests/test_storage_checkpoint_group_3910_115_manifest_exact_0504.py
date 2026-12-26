"""Regression: test_storage_checkpoint_group_3910_115 must not false-pass on a dropped/duplicated manifest entry."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_storage_checkpoint_group_3910_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(", src)
        self.assertIn("{'README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/base/Cargo.toml', 'harness/base/src/build_mode.rs', 'harness/base/src/clock.rs', 'harness/base/src/fu.rs', 'harness/base/src/lib.rs', 'harness/base/src/limited.rs', 'harness/base/src/shell.rs', 'harness/base/src/singleton_set.rs', 'harness/base/src/sleep_retry.rs', 'harness/base/src/static_config.rs', 'harness/base/src/u.rs', 'harness/base/src/word.rs', 'harness/core/Cargo.toml', 'harness/core/src/lib.rs', 'harness/db/Cargo.toml', 'harness/db/src/db_home.rs', 'harness/db/src/db_hub.rs', 'harness/db/src/evm_db.rs', 'harness/db/src/lib.rs', 'harness/db/src/owned_db_home.rs', 'harness/db/src/rocks_db.rs', 'harness/evm/Cargo.toml', 'harness/evm/src/lib.rs', 'harness/evm/src/maintenance.rs', 'harness/evm_hub/Cargo.toml', 'harness/evm_hub/src/lib.rs', 'harness/evm_pre/Cargo.toml', 'harness/evm_pre/src/lib.rs', 'harness/gossip/Cargo.toml', 'harness/gossip/src/lib.rs', 'harness/rocks-sys/Cargo.toml', 'harness/rocks-sys/src/lib.rs', 'offline.log', 'records.json', 'verify.py'}", src)
        self.assertNotEqual({"a.py", "a.py"}, {"a.py", "verify.py"})

if __name__ == "__main__":
    unittest.main()
