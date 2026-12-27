"""Regression: test_vaults_behavior_subaccount_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_vaults_behavior_subaccount_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../src/vaults/tests/sub_account_derive_address_115.rs', '../../../src/vaults/tests/sub_account_derive_address_115.tsv', '../../../src/vaults/tests/sub_account_is_sub_account_115.rs', '../../../src/vaults/tests/sub_account_is_sub_account_115.tsv', '../../../src/vaults/tests/sub_account_master_lookup_115.rs', '../../../src/vaults/tests/sub_account_master_lookup_115.tsv', 'README.md', 'offline.log', 'verification.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
