"""Regression: test_evm_rpc_i3922_forwarder_module_new_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_evm_rpc_i3922_forwarder_module_new_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'bodies.bin', 'cgusim-evmrpc.json', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/evmrpc/Cargo.toml', 'harness/evmrpc/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'README.md', 'records.json', 'simulate.py', 'targets.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
