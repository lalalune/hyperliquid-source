"""Regression: test_node_runtime_node_src_locations_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_node_src_locations_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/node/Cargo.toml', 'probe-src/node/src/abci_latency_sampler.rs', 'probe-src/node/src/abci_stream.rs', 'probe-src/node/src/artifact.rs', 'probe-src/node/src/aux.rs', 'probe-src/node/src/channel.rs', 'probe-src/node/src/connections.rs', 'probe-src/node/src/evm_kvs.rs', 'probe-src/node/src/firewall_ips.rs', 'probe-src/node/src/gossip_config.rs', 'probe-src/node/src/gossip_rpc.rs', 'probe-src/node/src/gossip_rpc_client.rs', 'probe-src/node/src/group_and_seq_sampler.rs', 'probe-src/node/src/hl_node.rs', 'probe-src/node/src/lib.rs', 'probe-src/node/src/local_abci_state.rs', 'probe-src/node/src/node.rs', 'probe-src/node/src/node_port.rs', 'probe-src/node/src/nv_stream.rs', 'probe-src/node/src/startup.rs', 'probe-src/node/src/stream_msg.rs', 'probe-src/node/src/utils.rs', 'probe-src/node/src/visor_time_lock.rs', 'probe.bin', 'records.json', 'target.json']", src)
if __name__ == "__main__":
    unittest.main()
