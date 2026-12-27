"""Regression: test_evm_rpc_i3922_store_block_tx_count_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_evm_rpc_i3922_store_block_tx_count_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/mybin/Cargo.toml', 'harness/mybin/src/main.rs', 'harness/mylib/Cargo.toml', 'harness/mylib/src/lib.rs', 'offline.log', 'records.json', 'variants.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
