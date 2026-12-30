"""Regression: test_evm_rpc_dependency_locations_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_evm_rpc_dependency_locations_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/hl/z_vendor/axum-core/src/body.rs', 'probe-src/hl/z_vendor/axum/src/handler/mod.rs', 'probe-src/hl/z_vendor/jsonrpsee-core/src/server/rpc_module.rs', 'probe-src/rpcdeploc/Cargo.toml', 'probe-src/rpcdeploc/src/lib.rs', 'probe-src/z_forks/reth-rpc-eth-types/src/fee_history.rs', 'probe.bin', 'records.json', 'target.json']", src)
if __name__ == "__main__":
    unittest.main()
