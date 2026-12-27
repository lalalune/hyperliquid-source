"""Regression: test_consensus_node_src_locations_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_consensus_node_src_locations_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/node/Cargo.toml', 'probe-src/node/src/consensus/config.rs', 'probe-src/node/src/consensus/execution_state.rs', 'probe-src/node/src/consensus/heartbeat_tracker.rs', 'probe-src/node/src/consensus/latency_samplers.rs', 'probe-src/node/src/consensus/liner.rs', 'probe-src/node/src/consensus/mempool.rs', 'probe-src/node/src/consensus/mod.rs', 'probe-src/node/src/consensus/network.rs', 'probe-src/node/src/consensus/node_ips.rs', 'probe-src/node/src/consensus/rpc.rs', 'probe-src/node/src/consensus/server.rs', 'probe-src/node/src/consensus/signature_tracker.rs', 'probe-src/node/src/consensus/signed.rs', 'probe-src/node/src/consensus/state.rs', 'probe-src/node/src/consensus/timer.rs', 'probe-src/node/src/consensus/types.rs', 'probe-src/node/src/consensus/validator_set.rs', 'probe-src/node/src/consensus/validator_stakes.rs', 'probe-src/node/src/lib.rs', 'probe.bin', 'records.json', 'target.json']", src)
if __name__ == "__main__":
    unittest.main()
