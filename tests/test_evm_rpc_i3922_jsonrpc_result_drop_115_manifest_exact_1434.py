"""Regression: test_evm_rpc_i3922_jsonrpc_result_drop_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_evm_rpc_i3922_jsonrpc_result_drop_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/alt/allocator_api2_0_2_21/Cargo.lock', 'harness/alt/allocator_api2_0_2_21/Cargo.toml', 'harness/alt/indexmap_2_14_2/Cargo.lock', 'harness/alt/indexmap_2_14_2/Cargo.toml', 'harness/alt/indexmap_2_7_1/Cargo.lock', 'harness/alt/indexmap_2_7_1/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'panic_locations.py', 'records.json', 'variants.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
