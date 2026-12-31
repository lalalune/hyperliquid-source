"""Regression: test_bridge_i3917_arbitrum_contract_registry_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_i3917_arbitrum_contract_registry_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'chain_names.py', 'contract_addresses.o.bin', 'control/Cargo.lock', 'control/Cargo.toml', 'control/probe.rs', 'evm_chain_display.o.bin', 'fde_sizes.py', 'from_iter.o.bin', 'inner_fold.o.bin', 'lto/Cargo.lock', 'lto/Cargo.toml', 'lto/lib.rs', 'lto/main.rs', 'offline.log', 'outer_collect.o.bin', 'outer_fold.o.bin', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/ext/Cargo.toml', 'probe/ext/lib.rs', 'probe/probe.rs', 'records.json', 'register.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
