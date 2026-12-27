"""Regression: test_l1_shared_src_locations_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_l1_shared_src_locations_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/l1/Cargo.toml', 'probe-src/l1/src/agent_tracker.rs', 'probe-src/l1/src/bole/mod.rs', 'probe-src/l1/src/bole/user_state.rs', 'probe-src/l1/src/chain_ext.rs', 'probe-src/l1/src/hyperliquidity.rs', 'probe-src/l1/src/lib.rs', 'probe-src/l1/src/nonce_set.rs', 'probe-src/l1/src/raw_signature_tracker.rs', 'probe-src/l1/src/simulate_panic.rs', 'probe-src/l1/src/utils.rs', 'probe.bin', 'records.json', 'target.json']", src)
if __name__ == "__main__":
    unittest.main()
