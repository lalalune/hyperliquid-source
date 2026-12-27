"""Regression: test_evm_rpc_src_locations_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_evm_rpc_src_locations_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/evm_rpc/Cargo.toml', 'probe-src/evm_rpc/src/evm_rpc.rs', 'probe-src/evm_rpc/src/evm_store.rs', 'probe-src/evm_rpc/src/evm_write_forwarder.rs', 'probe-src/evm_rpc/src/expensive_call_limiter.rs', 'probe-src/evm_rpc/src/method_router.rs', 'probe-src/evm_rpc/src/reth_rpc_helpers_copied.rs', 'probe-src/evm_rpc/src/zz_probe_root.rs', 'probe.bin', 'records.json', 'target.json']", src)
if __name__ == "__main__":
    unittest.main()
