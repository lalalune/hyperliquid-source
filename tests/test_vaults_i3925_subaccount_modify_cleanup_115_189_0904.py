"""Regression: test_vaults_i3925_subaccount_modify_cleanup_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_vaults_i3925_subaccount_modify_cleanup_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'candidate.bin', 'candidate.dis', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/eq/Cargo.toml', 'harness/eq/src/lib.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/err.rs', 'harness/l1/src/hash.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/map.rs', 'harness/l1/src/sub_account.rs', 'harness/l1/src/vault.rs', 'offline.log', 'records.json', 'target.bin', 'target.dis', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
