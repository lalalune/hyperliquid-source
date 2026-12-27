"""Regression: test_evm_rpc_i3922_forwarder_response_drops_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_evm_rpc_i3922_forwarder_response_drops_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/alt/bytes_1_12_2/Cargo.lock', 'harness/alt/bytes_1_12_2/Cargo.toml', 'harness/alt/futures_0_3_34/Cargo.lock', 'harness/alt/futures_0_3_34/Cargo.toml', 'harness/alt/hyper_0_14_32/Cargo.lock', 'harness/alt/hyper_0_14_32/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'variants.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
