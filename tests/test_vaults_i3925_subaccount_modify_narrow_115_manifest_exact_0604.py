"""Regression: test_vaults_i3925_subaccount_modify_narrow_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_vaults_i3925_subaccount_modify_narrow_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/eq/Cargo.toml', 'harness/eq/src/lib.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/err.rs', 'harness/l1/src/hash.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/map.rs', 'harness/l1/src/sub_account.rs', 'harness/l1/src/vault.rs', 'narrow.py', 'offline.log', 'README.md'}", src)

if __name__ == "__main__":
    unittest.main()
